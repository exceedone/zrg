using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace ZRGAgent;

public sealed class Worker(
    ILogger<Worker> logger,
    IOptions<ZrgOptions> options,
    FirewallService firewall,
    RdpSessionMonitor monitor,
    IHttpClientFactory httpFactory) : BackgroundService
{
    private readonly ZrgOptions _opt = options.Value;
    private readonly HashSet<int> _monitoredSessions = [];
    private readonly bool _useExment = !string.IsNullOrEmpty(options.Value.ExmentApiUrl);
    private EventLogger? _eventLogger;
    private WhitelistWatcher? _whitelist;
    /// <summary>記録される人への通知の文（Z-03）。ZRGMonitor はこれがないと記録しない。</summary>
    private readonly string _noticeArgument = RecordingNotice.EncodeArgument(options.Value);
    private ConnectionGuard? _guard;
    private PolicyMonitor? _policy;
    private DateTime? _lastRetention;
    /// <summary>セッションごとの記録の受け口（Z-10 の 2 段目。ZRGMonitor はパイプで送り、サービスが書く）。</summary>
    private RecordSessions? _records;
    /// <summary>鎖の先を外に置く（Z-10 の 2 段目。1 時間ごととセッションの終わりに、events と Exment へ）。</summary>
    private readonly RecordDigestTracker _digests = new();
    private DateTime? _lastDigest;
    /// <summary>接続の時間の制限（Z-08）。AllowedHours・MaxSessionMinutes がなければ null（何もしない）。</summary>
    private SessionTimeLimiter? _timeLimit;
    /// <summary>Exment の承認の反映（Z-07）と、承認の期限で許可を外すこと（Z-08）。Exment を使わないときは null。</summary>
    private ApprovalHandler? _approvals;
    /// <summary>ファイルのコピーの記録（Z-09）。ZRGMonitor に渡す設定と、filecopy.log から events・Exment に出すまでためるところ。</summary>
    private readonly string _fileCopyArgument = FileCopySettings.FromOptions(options.Value).Encode();
    private readonly ConcurrentDictionary<int, string> _sessionUsers = new();
    private FileCopyCollector? _fileCopies;
    /// <summary>ゲートウェイの IP・CIDR（Z-11）。空なら今のまま。</summary>
    private GatewayList _gateway = GatewayList.Empty;
    /// <summary>ログオンの直後の確かめ（Z-12 の (b)）。LogonVerification が Off（既定）なら null（何もしない。今と同じ）。</summary>
    private LogonVerifier? _logonVerifier;
    private LogonVerifySessionUi? _logonVerifyUi;

    private static readonly JsonSerializerOptions s_json = ExmentJson.Options;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        // ゲートウェイの役（Z-11 の 5.2。既定の Endpoint なら今のまま下へ）
        var role = AgentRoles.Parse(_opt.Role, out var roleValid);
        if (!roleValid)
            logger.LogWarning("Role の値 {Value} が読めません（Endpoint か Gateway）。Endpoint（接続先の PC。今までの動き）で動作します", _opt.Role);
        if (role == AgentRole.Gateway)
        {
            try
            {
                await new GatewayRoleRunner(_opt, httpFactory, logger).RunAsync(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
            }
            return;
        }

        var mode = _useExment ? "Exment 連携" : "スタンドアロン";
        logger.LogInformation("ZRG Agent 起動 (モード: {Mode}, ポーリング間隔: {Sec}秒, RDP ポート: {Port})",
            mode, _opt.PollIntervalSeconds, _opt.RdpPort);

        _eventLogger = new EventLogger(_opt.MonitorOutputDir);
        _fileCopies = new FileCopyCollector(id => _sessionUsers.GetValueOrDefault(id, ""));
        _records = new RecordSessions(_opt.MonitorOutputDir, new Win32PipeClientSessionReader(), msg =>
        {
            logger.LogInformation("{Message}", msg);
            _eventLogger?.Log(msg);
        }, onAppend: _fileCopies.Accept);
        if (_opt.EnableMonitor)
        {
            var fc = FileCopySettings.FromOptions(_opt);
            logger.LogInformation("ファイルのコピーの記録: SHA-256 は {MB} MB まで・持ちこみを照らすのは {Min} 分・足すフォルダー {Folders}",
                fc.HashMaxBytes / 1024 / 1024, fc.MatchMinutes, fc.WatchFolders.Count == 0 ? "なし" : string.Join("; ", fc.WatchFolders));
        }

        _gateway = LoadGateway();

        if (!_useExment)
        {
            var whitelistPath = Path.Combine(Path.GetDirectoryName(_opt.MonitorOutputDir)
                ?? @"C:\ZRG", "whitelist.txt");
            _whitelist = new WhitelistWatcher(whitelistPath, firewall, logger, _gateway);
            _whitelist.Reload();
            logger.LogInformation("スタンドアロンモード: {Path} で IP を管理", whitelistPath);
        }

        // 承認（Z-07）の反映。承認で開けた IP を覚え、期限・一覧から消えたときに外す（whitelist の IP は外さない。Z-08）
        if (_useExment)
        {
            _approvals = new ApprovalHandler(firewall, () => DateTime.Now, _whitelist == null ? null : _whitelist.Lists,
                msg => _eventLogger?.Log(msg), logger, _gateway, _opt.ApprovalRequiresUser, OnApprovalStartExpired);
            LoadApprovalRules();
        }
        _guard = CreateGuard();
        _timeLimit = CreateTimeLimiter(_guard.Mode);
        _logonVerifier = CreateLogonVerifier(_guard.Mode);
        // ゲートウェイの IP に RDP を開ける（Z-11）。AutoBlockOnStart で閉じる前に
        OpenGatewayRules();
        _policy = new PolicyMonitor(new RdpPolicySource(new WindowsRegistryReader(), new WindowsFirewallReader()),
            _opt.RdpPort, msg => _eventLogger?.Log(msg), logger, _gateway);
        CheckPolicy();
        // 承認を先に読んでおく（はじめのイベントを、承認がない状態で判定しないように）
        if (_useExment) await PollApprovals(ct);

        // RDP を閉じるのは、許可の IP（whitelist・承認）を開けたあと（Z-19）。止めるときに戻す
        var lifecycle = new RdpFirewallLifecycle(firewall,
            new DefaultRdpRules(new WindowsDefaultRuleStore(), new FileDisabledRuleState(FileDisabledRuleState.DefaultPath), logger), logger);
        try
        {
            lifecycle.OnStart(_opt.AutoBlockOnStart);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "起動のときの Firewall の扱いに失敗");
        }

        try
        {
            if (_opt.EnableMonitor)
                LaunchMonitorsForExistingSessions();
            LoadExistingTimeLimits();
            LoadExistingLogonVerifications();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var events = CollectEvents();
                    // 開始期限（Z-12）: ログオンを先に数える（期限で外す前に）
                    _approvals?.NoteLogons(events);
                    if (_useExment) await PollApprovals(ct);
                    RemoveExpiredApprovals();
                    CheckConnections(events);
                    CheckLogonVerifications(events);
                    CheckTimeLimits(events);
                    LaunchMonitorsForNewSessions(events);
                    StopMonitorsForEndedSessions(events);
                    CheckPolicy();
                    CleanRecords();
                    SendRecordDigests();
                    PublishFileCopies();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "ポーリングサイクルでエラーが発生");
                }

                await Task.Delay(TimeSpan.FromSeconds(_opt.PollIntervalSeconds), ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // 止めるとき（前は Task.Delay の例外で、下の後始末まで来ていなかった）
        }
        finally
        {
            try
            {
                lifecycle.OnStop();
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "停止するときに Windows の「リモート デスクトップ」の規則を戻せませんでした（ZRGAgent.exe --restore-firewall で戻せます）");
            }
            _logonVerifyUi?.Dispose();
            SessionLauncher.StopAllMonitors(logger);
            CloseAllRecords();
            PublishFileCopies(wait: true);
            _whitelist?.Dispose();
            _eventLogger?.Dispose();
        }
    }

    private List<RdpSessionEvent> CollectEvents()
    {
        var events = monitor.GetNewEvents();
        if (events.Count == 0) return events;

        logger.LogInformation("RDP イベント {Count} 件を検出", events.Count);
        foreach (var ev in events)
        {
            logger.LogInformation("  [{Type}] {User} from {Addr} at {Time}",
                ev.EventType, ev.UserName, ev.SourceAddress, ev.Timestamp);
            _eventLogger?.Log(ev);
        }

        if (_useExment) _ = SendEventsToExment(events);
        return events;
    }

    /// <summary>許可していない接続の見張り（Z-05）。Mode が読めないときは Detect（勝手に切らない）。</summary>
    private ConnectionGuard CreateGuard()
    {
        var mode = ProtectionModes.Parse(_opt.Mode, out var valid);
        if (!valid)
            logger.LogWarning("Mode の値 {Value} が読めません（Detect か Block）。Detect（通知のみ）で動作します", _opt.Mode);
        logger.LogInformation("許可していない接続: {Mode}（{Text}）", mode,
            mode == ProtectionMode.Block ? "ブロック: Firewall で閉じ、セッションを切断する" : "通知のみ");
        _eventLogger?.Log($"許可していない接続のモード: {mode}");
        if (mode == ProtectionMode.Block && !_useExment && firewall.AllowedCount == 0)
            logger.LogWarning("Block ですが、whitelist に IP がありません。RDP の接続はすべてブロックします");

        // 直接の接続でも承認の利用者と合わせる（Z-12 の ApprovalRequiresUser。既定 false で今のまま）。Exment 連携のときだけ
        var requireUser = _opt.ApprovalRequiresUser && _approvals != null;
        if (_opt.ApprovalRequiresUser && _approvals == null)
            logger.LogWarning("ApprovalRequiresUser は Exment 連携のときだけ効きます（スタンドアロンでは使いません）");
        if (requireUser)
        {
            logger.LogInformation("承認の利用者の照合: する（承認の IP から来た接続でも、ログオンした人が承認の user_name と違えば許可していない接続とする）");
            _eventLogger?.Log("承認の利用者の照合: する（ApprovalRequiresUser）");
        }

        // ゲートウェイから来た接続は利用者で判定する（Z-11）。Exment の承認の user_name。スタンドアロンでは許す利用者がいない（全部を許可していないものとする）
        return new ConnectionGuard(mode, firewall.IsAllowed, new ConnectionBlocker(firewall, logger),
            msg => _eventLogger?.Log(msg), logger, _gateway, _approvals == null ? null : _approvals.IsUserApproved,
            requireUser ? _approvals!.CheckApprovalUser : null);
    }

    /// <summary>GatewayAddresses を読む（Z-11）。読めないものは警告を出して使わない。空なら今のまま（何もしない）。</summary>
    private GatewayList LoadGateway()
    {
        var gateway = GatewayList.Parse(_opt.GatewayAddresses, out var rejected);
        foreach (var r in rejected)
        {
            logger.LogWarning("GatewayAddresses の値を飛ばしました: {Value}", r);
            _eventLogger?.Log($"設定の警告: GatewayAddresses の値を飛ばしました: {r}");
        }
        if (gateway.IsEmpty) return gateway;

        var list = string.Join(", ", gateway.Ranges);
        logger.LogInformation("ゲートウェイ: {List}（ここから来た接続は IP でなく利用者で判定。whitelist の IP では許さない）", list);
        _eventLogger?.Log($"ゲートウェイ: {list}");
        if (!_useExment)
        {
            logger.LogWarning("GatewayAddresses がありますが、スタンドアロン（Exment なし）では利用者の承認がないため、ゲートウェイから来た RDP の接続はすべて許可していないものとして扱います（Mode に合わせて知らせる・切る）");
            _eventLogger?.Log("設定の警告: スタンドアロンでは、ゲートウェイから来た接続はすべて許可していないものとして扱います");
        }
        return gateway;
    }

    /// <summary>ゲートウェイの IP に RDP を開け、前にゲートウェイとして開けていまの一覧にない規則を外す（Z-11）。</summary>
    private void OpenGatewayRules()
    {
        // 空なら何もしない（今の動きを変えない。Firewall も読まない）。空にしたときの前の規則は README のとおり手で消す
        if (_gateway.IsEmpty) return;
        try
        {
            foreach (var r in _gateway.OpenRules(firewall))
                logger.LogError("ゲートウェイ {Address} に RDP を開けられませんでした", r);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "ゲートウェイの IP に RDP を開けられませんでした");
        }
        try
        {
            var removed = _gateway.RemoveStaleRules(new WindowsFirewallReader().ReadInboundRules(), firewall,
                _whitelist == null ? null : _whitelist.Lists);
            foreach (var r in removed)
            {
                logger.LogInformation("GatewayAddresses にないゲートウェイの規則を削除しました: {Address}", r);
                _eventLogger?.Log($"GatewayAddresses にないゲートウェイの規則を削除しました: {r}");
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "前のゲートウェイの規則を読めませんでした");
        }
    }

    /// <summary>接続の時間の制限（Z-08）。読めない設定は警告を出し、その部分は制限なしで動く。何も決めていなければ null。</summary>
    private SessionTimeLimiter? CreateTimeLimiter(ProtectionMode mode)
    {
        var policy = TimeLimitPolicy.FromOptions(_opt, out var warnings);
        foreach (var w in warnings)
        {
            logger.LogWarning("{Warning}", w);
            _eventLogger?.Log($"設定の警告: {w}");
        }
        // 承認の期限（ApprovalExpired）は Exment 連携のときに見る。AllowedHours・MaxSessionMinutes が空でも効く
        if (!policy.Enabled && !_useExment)
        {
            logger.LogInformation("接続の時間の制限: なし（AllowedHours・MaxSessionMinutes が決まっていない）");
            return null;
        }
        var text = policy.Describe(mode, approvalExpiry: _useExment);
        logger.LogInformation("接続の時間の制限: {Text}", text);
        _eventLogger?.Log($"接続の時間の制限: {text}");
        return new SessionTimeLimiter(policy, mode, () => DateTime.Now, new WtsSessionControl(logger),
            new ConnectionBlocker(firewall, logger), msg => _eventLogger?.Log(msg), logger,
            approvalExpiry: _useExment, isWhitelisted: _whitelist == null ? null : _whitelist.Covers, gateway: _gateway);
    }

    /// <summary>
    /// ログオンの直後の確かめ（Z-12 の (b)）。LogonVerification が Off（既定）・読めない・スタンドアロンなら null（何もしない。今と同じ）。
    /// 確かめは Exment（zrg/verify）。窓は ZRGMonitor を確かめの形で起動する（EnableMonitor に関係なく）。
    /// </summary>
    private LogonVerifier? CreateLogonVerifier(ProtectionMode mode)
    {
        var policy = LogonVerificationPolicy.FromOptions(_opt, _useExment, out var warnings);
        foreach (var w in warnings)
        {
            logger.LogWarning("{Warning}", w);
            _eventLogger?.Log($"設定の警告: {w}");
        }
        var text = policy.Describe(mode);
        logger.LogInformation("ログオンの確認: {Text}", text);
        if (!policy.Enabled) return null;
        _eventLogger?.Log($"ログオンの確認: {text}");

        var blocker = new ConnectionBlocker(firewall, logger);
        _logonVerifyUi = new LogonVerifySessionUi(Path.Combine(AppContext.BaseDirectory, "ZRGMonitor.exe"), new Win32PipeClientSessionReader(),
            msg => _eventLogger?.Log(msg), logger);
        var sender = new LogonVerificationSender(httpFactory, _opt, logger);
        return new LogonVerifier(policy, mode, () => DateTime.Now, _logonVerifyUi, new ExmentTotpVerifier(httpFactory, _opt, logger),
            blocker, blocker, new WtsSessionControl(logger), r => _ = sender.SendAsync([r]), msg => _eventLogger?.Log(msg), logger,
            isWhitelisted: _whitelist == null ? null : _whitelist.Covers, gateway: _gateway);
    }

    /// <summary>起動のときに、いまつながっている RDP のセッションにも確かめを求める（Z-12。前に通ったかは分からないので）。</summary>
    private void LoadExistingLogonVerifications()
    {
        if (_logonVerifier == null) return;
        try
        {
            var count = _logonVerifier.LoadExisting();
            if (count > 0) logger.LogInformation("ログオンの確認: 現在接続している RDP のセッション {Count} 件にも求めます", count);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "現在接続しているセッションを取得できませんでした（ログオンの確認）");
        }
    }

    /// <summary>ログオンの確かめ（Z-12）。ログオン・再接続で始め、時間が来たものを通らなかったものとする。</summary>
    private void CheckLogonVerifications(List<RdpSessionEvent> events)
    {
        if (_logonVerifier == null) return;
        _logonVerifier.OnEvents(events);
        _logonVerifier.Tick();
    }

    /// <summary>起動のときに、いまつながっている RDP のセッションを拾う（Z-08）。</summary>
    private void LoadExistingTimeLimits()
    {
        if (_timeLimit == null) return;
        try
        {
            var count = _timeLimit.LoadExisting();
            logger.LogInformation("接続の時間の制限: 現在接続している RDP のセッション {Count} 件を見ます", count);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "現在接続しているセッションを取得できませんでした（接続の時間の制限）");
        }
    }

    /// <summary>接続の時間の制限（Z-08）。出来事で数え始め・忘れ、期限を過ぎたものを events と Exment に出す。</summary>
    private void CheckTimeLimits(List<RdpSessionEvent> events)
    {
        if (_timeLimit == null) return;
        _timeLimit.OnEvents(events);
        var findings = _timeLimit.Tick();
        if (findings.Count > 0 && _useExment)
            _ = new SessionTimeLimitSender(httpFactory, _opt, logger).SendAsync(findings);
    }

    /// <summary>記録の保存期間と容量の上限（Z-10）。起動のときと 1 時間ごと。session_* のフォルダーだけを消す。</summary>
    private void CleanRecords()
    {
        if (!PolicyMonitor.IsDue(_lastRetention, DateTime.Now, 60)) return;
        _lastRetention = DateTime.Now;
        try
        {
            var plan = RecordRetention.Plan(RecordRetention.Scan(_opt.MonitorOutputDir), DateTime.Now,
                _opt.RecordRetentionDays, _opt.RecordMaxTotalMB, _opt.RecordActiveMinutes);
            if (plan.Count == 0) return;
            var digests = new List<RecordDigest>();
            var (deleted, freed, failed) = RecordRetention.Apply(_opt.MonitorOutputDir, plan, (folder, tip) =>
            {
                // 消したフォルダーの鎖の先を残す（「正しく消した」と「勝手に消された」を分ける）
                var d = _digests.TakeFinal(folder.Path, tip, RecordDigest.RetentionDeleted, DateTime.Now);
                if (d != null) digests.Add(d);
                else _eventLogger?.Log($"RecordRetention	deleted	folder={Path.GetFileName(folder.Path)}	digest=なし（manifest がない）");
            });
            PublishDigests(digests);
            logger.LogInformation("古い記録を {Count} 個削除しました（{MB} MB。保存は {Days} 日・上限 {Max} MB）",
                deleted, freed / 1024 / 1024, _opt.RecordRetentionDays, _opt.RecordMaxTotalMB);
            _eventLogger?.Log($"RecordRetention\tdeleted={deleted}\tfreedMB={freed / 1024 / 1024}");
            foreach (var f in failed) logger.LogWarning("記録を削除できませんでした: {Path}", f);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "古い記録の片づけに失敗");
        }
    }

    /// <summary>鎖の先を events に書き、Exment に送る（Exment を使わないときは events だけ）。</summary>
    private void PublishDigests(List<RecordDigest> digests, bool wait = false)
    {
        if (digests.Count == 0) return;
        foreach (var d in digests) _eventLogger?.Log(d.EventLine);
        if (!_useExment) return;
        var send = new RecordDigestSender(httpFactory, _opt, logger).SendAsync(digests);
        if (wait) send.Wait(TimeSpan.FromSeconds(5));
    }

    /// <summary>1 時間ごとに、開いている記録の鎖の先（変わったものだけ）を送る。先に追記したログを manifest に載せる。</summary>
    private void SendRecordDigests()
    {
        if (_records == null || !PolicyMonitor.IsDue(_lastDigest, DateTime.Now, 60)) return;
        _lastDigest = DateTime.Now;
        try
        {
            PublishDigests(_digests.TakeChanged(_records.Snapshot(checkpoint: true), RecordDigest.Hourly, DateTime.Now));
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "記録の鎖の先を送れませんでした");
        }
    }

    /// <summary>セッションの記録を閉じ、最後の鎖の先を送る。</summary>
    private void CloseRecords(int sessionId, string reason)
    {
        if (_records?.Close(sessionId) is not { } closed) return;
        var d = _digests.TakeFinal(closed.FolderPath, closed.Tip, reason, DateTime.Now);
        if (d != null) PublishDigests([d]);
    }

    /// <summary>サービスを止めるとき。すべての記録を閉じ、鎖の先を送る（送り終わるのを少し待つ）。</summary>
    private void CloseAllRecords()
    {
        if (_records == null) return;
        try
        {
            var digests = _records.CloseAll()
                .Select(c => _digests.TakeFinal(c.FolderPath, c.Tip, RecordDigest.ServiceStop, DateTime.Now))
                .OfType<RecordDigest>().ToList();
            PublishDigests(digests, wait: true);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "停止するときに記録を閉じられませんでした");
        }
    }

    /// <summary>filecopy.log で届いたファイルのコピー・リダイレクトのドライブを events に書き、Exment に送る（Z-09）。</summary>
    private void PublishFileCopies(bool wait = false)
    {
        if (_fileCopies == null) return;
        var (events, dropped, invalid) = _fileCopies.Drain();
        foreach (var e in events) _eventLogger?.Log(e.EventLine);
        if (dropped > 0 || invalid > 0)
        {
            logger.LogWarning("ファイルのコピーの記録: バッファーに収まらず {Dropped} 件、読めずに {Invalid} 件を events・Exment に出しませんでした（filecopy.log には残る）", dropped, invalid);
            _eventLogger?.Log($"{FileCopyLog.FileCopyType}	dropped={dropped}	invalid={invalid}");
        }
        if (events.Count == 0 || !_useExment) return;
        var send = new FileCopySender(httpFactory, _opt, logger).SendAsync(events);
        if (wait) send.Wait(TimeSpan.FromSeconds(5));
    }

    /// <summary>この PC の RDP のポリシー違反を調べる（Z-06。起動のときと PolicyCheckIntervalMinutes ごと）。読むだけ。</summary>
    private void CheckPolicy()
    {
        if (_policy == null || !PolicyMonitor.IsDue(_policy.LastRun, DateTime.Now, _opt.PolicyCheckIntervalMinutes)) return;
        try
        {
            var violations = _policy.RunOnce(DateTime.Now);
            if (violations.Count > 0 && _useExment) _ = SendViolationsToExment(violations);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "ポリシーの確認に失敗");
        }
    }

    /// <summary>ポリシー違反を Exment に送る（Z-06）。<c>/zrg/events</c> に event_type を PolicyViolation で。</summary>
    private async Task SendViolationsToExment(List<PolicyViolation> violations)
    {
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(_opt.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", _opt.ExmentApiToken);

            var now = DateTime.Now.ToString("o");
            var payload = violations.Select(v => new
            {
                timestamp = now,
                event_type = "PolicyViolation",
                policy_id = v.Id,
                severity = v.Severity,
                title = v.Title,
                detail = v.Detail,
                remedy = v.Remedy,
                machine_name = Environment.MachineName,
            });

            var result = await ExmentEvents.PostAsync(client, $"{_opt.ExmentApiUrl}/zrg/events", payload);
            if (!result.IsSuccessStatusCode) throw new HttpRequestException($"status {(int)result.StatusCode}");
            logger.LogInformation("Exment にポリシー違反 {Count} 件を送信しました", violations.Count);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Exment へのポリシー違反の送信に失敗");
        }
    }

    private void CheckConnections(List<RdpSessionEvent> events)
    {
        if (_guard == null || events.Count == 0) return;
        var findings = _guard.Check(events);
        if (findings.Count > 0 && _useExment) _ = SendFindingsToExment(findings);
    }

    /// <summary>許可していない接続を Exment に送る（Z-05）。形はイベントと同じ <c>/zrg/events</c> に、event_type を UnauthorizedConnection で。</summary>
    private async Task SendFindingsToExment(List<GuardFinding> findings)
    {
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(_opt.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", _opt.ExmentApiToken);

            var payload = findings.Select(f => new
            {
                timestamp = f.Event.Timestamp.ToString("o"),
                event_type = "UnauthorizedConnection",
                reason = f.UserMismatch ? "ApprovalUserMismatch" : null,
                original_event_type = f.Event.EventType,
                kind = f.Kind.ToString(),
                mode = f.Mode.ToString(),
                action = f.ActionText,
                address_blocked = f.AddressBlocked,
                session_disconnected = f.SessionDisconnected,
                user_name = f.Event.UserName,
                source_address = f.Event.SourceAddress,
                session_id = f.Event.SessionId,
                machine_name = Environment.MachineName,
            });

            var result = await ExmentEvents.PostAsync(client, $"{_opt.ExmentApiUrl}/zrg/events", payload);
            if (!result.IsSuccessStatusCode) throw new HttpRequestException($"status {(int)result.StatusCode}");
            logger.LogInformation("Exment に許可していない接続 {Count} 件を送信しました", findings.Count);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Exment への許可していない接続の送信に失敗");
        }
    }

    private void LaunchMonitorsForExistingSessions()
    {
        var sessions = SessionLauncher.GetActiveSessions(logger);
        if (sessions.Count == 0)
        {
            logger.LogInformation("アクティブなユーザーセッションはありません");
            return;
        }

        var monitorExe = Path.Combine(AppContext.BaseDirectory, "ZRGMonitor.exe");
        if (!File.Exists(monitorExe))
        {
            logger.LogWarning("ZRGMonitor.exe が見つかりません: {Path}", monitorExe);
            return;
        }

        foreach (var (sid, user) in sessions)
        {
            _monitoredSessions.Add(sid);
            StartMonitor(sid, monitorExe);
            _eventLogger?.Log($"既存セッション検出: Session {sid} ({user}) → Monitor 起動");
            logger.LogInformation("既存セッション検出: Session {Id} ({User}) → Monitor 起動", sid, user);
        }
    }

    private void LaunchMonitorsForNewSessions(List<RdpSessionEvent> events)
    {
        if (!_opt.EnableMonitor) return;

        foreach (var ev in events.Where(e => (e.EventType.StartsWith("Logon") || e.EventType is "SessionLogon") && e.SessionId > 0))
        {
            if (!_monitoredSessions.Add(ev.SessionId)) continue;

            var monitorExe = Path.Combine(AppContext.BaseDirectory, "ZRGMonitor.exe");
            if (!File.Exists(monitorExe))
            {
                logger.LogWarning("ZRGMonitor.exe が見つかりません: {Path}", monitorExe);
                continue;
            }

            StartMonitor(ev.SessionId, monitorExe);
        }
    }

    /// <summary>記録の受け口（フォルダーとパイプ）を開いてから ZRGMonitor を起動する。起動できなければ受け口を閉じる。</summary>
    private void StartMonitor(int sessionId, string monitorExe)
    {
        if (_records == null) return;
        var userSid = SessionLauncher.GetSessionUserSid(sessionId, logger);
        if (userSid == null) return;
        _sessionUsers[sessionId] = AccountName(userSid);
        string pipeName;
        try
        {
            pipeName = _records.Open(sessionId, userSid);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Session {Id} の記録の受け口を開けませんでした（記録しません）", sessionId);
            return;
        }
        if (!SessionLauncher.LaunchMonitor(sessionId, monitorExe, pipeName, _opt.CaptureIntervalSeconds, _noticeArgument, _fileCopyArgument, logger))
            _records.Close(sessionId);
    }

    /// <summary>SID の名前（DOMAIN\user）。引けなければ SID のまま。</summary>
    private static string AccountName(SecurityIdentifier sid)
    {
        try
        {
            return sid.Translate(typeof(NTAccount)).Value;
        }
        catch (SystemException)
        {
            return sid.Value;
        }
    }

    private void StopMonitorsForEndedSessions(List<RdpSessionEvent> events)
    {
        foreach (var ev in events.Where(e => e.EventType is "SessionLogoff" && e.SessionId > 0))
        {
            if (_monitoredSessions.Remove(ev.SessionId))
            {
                SessionLauncher.StopMonitor(ev.SessionId, logger);
                CloseRecords(ev.SessionId, RecordDigest.SessionEnd);
            }
        }
    }

    private async Task SendEventsToExment(List<RdpSessionEvent> events)
    {
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(_opt.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", _opt.ExmentApiToken);

            var payload = events.Select(e => new
            {
                timestamp = e.Timestamp.ToString("o"),
                event_type = e.EventType,
                user_name = e.UserName,
                source_address = e.SourceAddress,
                session_id = e.SessionId,
                machine_name = Environment.MachineName,
            });

            var result = await ExmentEvents.PostAsync(client, $"{_opt.ExmentApiUrl}/zrg/events", payload);
            if (!result.IsSuccessStatusCode) throw new HttpRequestException($"status {(int)result.StatusCode}");
            logger.LogInformation("Exment にイベントを送信しました");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Exment へのイベント送信に失敗");
        }
    }

    /// <summary>
    /// 開始期限（Z-12）までにログオンがなかった承認を外したとき。events に書き（ApprovalHandler が書く）、Exment の <c>/zrg/events</c> に
    /// <c>ApprovalStartExpired</c> を送る。
    /// </summary>
    private void OnApprovalStartExpired(ApprovalStartExpiredInfo info)
    {
        logger.LogInformation("承認の開始期限が来た（ログオンがなかった）: {Users} ({Addr}) 開始期限 {StartBy:yyyy-MM-dd HH:mm} → {Action}",
            info.Users, info.RemoteAddress, info.StartBy, info.Action);
        if (_useExment) _ = SendStartExpiredToExment(info);
    }

    private async Task SendStartExpiredToExment(ApprovalStartExpiredInfo info)
    {
        try
        {
            var client = ExmentEvents.CreateClient(httpFactory, _opt);
            object[] payload =
            [
                new
                {
                    timestamp = DateTime.Now.ToString("o"),
                    event_type = "ApprovalStartExpired",
                    reason = "StartBy",
                    action = info.Action,
                    user_name = info.Users,
                    source_address = info.RemoteAddress,
                    start_by = new DateTimeOffset(DateTime.SpecifyKind(info.StartBy, DateTimeKind.Local)).ToString("o"),
                    expires_at = info.ExpiresAt is { } e ? new DateTimeOffset(DateTime.SpecifyKind(e, DateTimeKind.Local)).ToString("o") : null,
                    machine_name = Environment.MachineName,
                },
            ];
            var result = await ExmentEvents.PostAsync(client, $"{_opt.ExmentApiUrl}/zrg/events", payload);
            if (!result.IsSuccessStatusCode) throw new HttpRequestException($"status {(int)result.StatusCode}");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Exment への承認の開始期限の知らせの送信に失敗");
        }
    }

    private async Task PollApprovals(CancellationToken ct)
    {
        try
        {
            var client = ExmentEvents.CreateClient(httpFactory, _opt);
            var response = await client.GetAsync(ExmentEvents.ApprovalsUrl(_opt.ExmentApiUrl, Environment.MachineName), ct);
            if (!response.IsSuccessStatusCode)
            {
                // 読めないときは、一覧から消えたものを外さない（期限で外すのは RemoveExpiredApprovals がする）
                logger.LogWarning("Exment からの承認ポーリングに失敗: {Status}", (int)response.StatusCode);
                return;
            }

            var approvals = await response.Content.ReadFromJsonAsync<List<ApprovalRecord>>(s_json, ct);
            if (approvals == null || _approvals == null) return;

            var grants = _approvals.Apply(approvals);
            _timeLimit?.UpdateApprovals(grants);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Exment からの承認ポーリングに失敗");
        }
    }

    /// <summary>
    /// 起動のとき、前の起動で承認の印を付けて足した規則（ZRG-RDP-Allow-*）を読み、期限の過ぎたものをすぐ外す（Exment が読めなくても）。
    /// 一覧にないものは、はじめて一覧を読めたときに外す。Firewall は COM で読むだけ。
    /// </summary>
    private void LoadApprovalRules()
    {
        if (_approvals == null) return;
        try
        {
            var count = _approvals.LoadRules(new WindowsFirewallReader().ReadInboundRules());
            logger.LogInformation("前回の起動で承認で開けた規則 {Count} 件を読みました", count);
            RemoveExpiredApprovals();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "前回の起動で承認で開けた規則を読めませんでした（削除するのは、承認の一覧で開けたものだけになります）");
        }
    }

    /// <summary>期限が来た承認で開けた IP を閉じる（Z-08 の ApprovalExpired。Exment につながらないときも）。</summary>
    private void RemoveExpiredApprovals()
    {
        try
        {
            _approvals?.RemoveExpired();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "期限が来た承認の許可を削除できませんでした");
        }
    }
}
