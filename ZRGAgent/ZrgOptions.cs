namespace ZRGAgent;

public sealed class ZrgOptions
{
    public const string Section = "ZRG";

    public string ExmentApiUrl { get; set; } = "";
    /// <summary>
    /// 使うトークン（平文）。起動のときに <see cref="ExmentApiTokenProtected"/> を戻して入れる。
    /// appsettings.json に平文で書いてあったら、起動のときに守って書きかえ、平文を消す（Z-02）。
    /// </summary>
    public string ExmentApiToken { get; set; } = "";

    /// <summary>DPAPI（LocalMachine）で守ったトークン（base64）。tools/set-token.ps1 で書く。</summary>
    public string ExmentApiTokenProtected { get; set; } = "";
    public int PollIntervalSeconds { get; set; } = 30;
    public int RdpPort { get; set; } = 3389;
    public bool AutoBlockOnStart { get; set; }

    /// <summary>
    /// 許可していない接続（whitelist・承認にない IP からの RDP）を見つけたとき（Z-05）。
    /// "Detect"（既定。知らせるだけ）か "Block"（その IP を Firewall で閉じ、セッションを切る）。ほかの字は Detect。
    /// </summary>
    public string Mode { get; set; } = "Detect";

    /// <summary>
    /// RDP のゲートウェイ（RD Gateway など）の IP・CIDR（Z-11）。<c>,</c>・<c>;</c>・空白で区切る。空なら今のまま（既定）。
    /// ここから来た接続は IP でなく利用者で判定し（whitelist の IP では許さない）、Firewall はゲートウェイの IP に開け、PolicyCheck の P-07 で
    /// ゲートウェイ以外にも RDP が開いていないかを見る。書き方は <see cref="GatewayList"/>。
    /// </summary>
    public string GatewayAddresses { get; set; } = "";

    /// <summary>
    /// この ZRGAgent の役（Z-11 の 5.2）。<c>Endpoint</c>（既定。接続先の PC。今までの動き）か <c>Gateway</c>（RD Gateway のサーバー。
    /// RDG の <c>Microsoft-Windows-TerminalServices-Gateway/Operational</c> を読んで events・Exment〈<c>GatewayConnection</c>〉に出し、
    /// Mode が Block なら承認のない接続を WMI〈<c>Win32_TSGatewayConnection</c>〉で切る。RDP の Firewall の制御・ZRGMonitor・PolicyCheck はしない）。
    /// ほかの字は警告を出して Endpoint。Gateway は実機（試しの VM）でまだ確かめていない。書き方は <see cref="AgentRoles"/>。
    /// </summary>
    public string Role { get; set; } = "Endpoint";

    /// <summary>
    /// ゲートウェイの役（<c>Role=Gateway</c>）の定期の見直しの間隔（分。小数も可。Z-11 の 5.2）。既定 0（しない。イベントのときだけ判定する今の動き）。
    /// 0 より大きければ、その間隔ごとに RDG のいまの接続を承認で見直し、期限の過ぎた・取り消された承認の接続を Mode が Block なら 1 つずつ切る
    /// （Detect なら知らせるだけ）。1 分未満は 1 分、1440 分より大きいものは 1440 分。読めない値・負は警告を出して 0。Exment 連携でなければしない。
    /// 書き方は <see cref="GatewayRecheckSettings"/>。
    /// </summary>
    public string GatewayRecheckMinutes { get; set; } = "0";

    /// <summary>
    /// 直接の接続でも、ログオンした人を承認の <c>user_name</c> と合わせるか（Z-12）。既定 false（今のまま。承認の IP から来た接続は IP だけで許す）。
    /// true なら、承認で開けた IP から来たログオン・再接続で、その IP の承認のどれとも利用者が合わなければ、許可していない接続（Z-05）とする
    /// （Mode に合わせて知らせる・止める）。<c>user_name</c> が空の承認は IP だけ（いまの承認との互換）。whitelist・ゲートウェイは関係しない。
    /// Exment 連携のときだけ効く。
    /// </summary>
    public bool ApprovalRequiresUser { get; set; }

    /// <summary>
    /// ログオンの直後の確かめ（Z-12 の (b)。2 つ目の要素）。<c>Off</c>（既定。今のまま何もしない）か <c>Totp</c>
    /// （RDP のログオン・再接続のたびに、そのセッションに窓を出して認証アプリの 6 桁を聞き、Exment〈ExmentZRG の <c>zrg/verify</c>〉で確かめる）。
    /// ほかの字は警告を出して Off。Exment 連携のときだけ効く（TOTP の秘密は Exment にあり、PC には置かない）。書き方は <see cref="LogonVerificationPolicy"/>。
    /// </summary>
    public string LogonVerification { get; set; } = "Off";

    /// <summary>ログオンの確かめを待つ秒数（Z-12）。窓を出してから数える。15〜600。範囲の外は 60（既定）。</summary>
    public int LogonVerificationSeconds { get; set; } = LogonVerificationPolicy.DefaultSeconds;

    /// <summary>ログオンの確かめを求めない利用者・グループ（Z-12。管理者の保守用）。書き方は TimeLimitExemptUsers と同じ。</summary>
    public string LogonVerificationExemptUsers { get; set; } = "";

    /// <summary>
    /// ログオンの確かめに通らなかったとき、Mode が Block ならすること（Z-12）。<c>Disconnect</c>（既定。今の Block と同じ切断）か
    /// <c>LogoffAndBlock</c>（ログオフし、接続元の IP を <c>ZRG-RDP-Block-&lt;IP&gt;</c> で閉じる）。Detect では知らせるだけ。ほかの字は警告を出して Disconnect。
    /// </summary>
    public string LogonVerificationFailAction { get; set; } = "Disconnect";

    /// <summary>この PC の RDP のポリシー違反を調べる間隔（分。Z-06）。起動のときは必ず調べる。0 以下なら起動のときだけ。</summary>
    public int PolicyCheckIntervalMinutes { get; set; } = 60;

    public bool EnableMonitor { get; set; } = true;
    public string MonitorOutputDir { get; set; } = @"C:\ZRG\logs";
    public int CaptureIntervalSeconds { get; set; } = 10;

    /// <summary>記録（session_* のフォルダー）を残す日数（Z-10）。これより古いものは消す。0 以下なら日数では消さない。</summary>
    public int RecordRetentionDays { get; set; } = 90;

    /// <summary>記録の合計の上限（MB。Z-10）。超えたら古いものから消す。0 以下なら容量では消さない。</summary>
    public long RecordMaxTotalMB { get; set; } = 10240;

    /// <summary>この分数より新しく書かれた記録は「記録中」として消さない（Z-10）。</summary>
    public int RecordActiveMinutes { get; set; } = 60;

    /// <summary>記録される人への通知の窓の題名（Z-03）。空なら <see cref="RecordingNotice.DefaultTitle"/>。</summary>
    public string RecordingNoticeTitle { get; set; } = "";

    /// <summary>記録される人への通知の文（Z-03）。空なら <see cref="RecordingNotice.DefaultMessage"/>。改行は JSON の \n。</summary>
    public string RecordingNoticeMessage { get; set; } = "";

    /// <summary>
    /// つないでよい時間帯（Z-08）。例 <c>Mon-Fri 08:00-20:00; Sat 09:00-12:00</c>。日をまたぐ <c>22:00-06:00</c> も書ける。
    /// 空なら時間帯の制限なし（既定）。読めないときは起動のときに警告を出し、時間帯の制限なしで動く。書き方は <see cref="ZRGAgent.AllowedHours"/>。
    /// </summary>
    public string AllowedHours { get; set; } = "";

    /// <summary>1 回の接続（RDP のログオン・再接続から）の長さの上限（分。Z-08）。0 以下なら制限なし（既定）。</summary>
    public int MaxSessionMinutes { get; set; }

    /// <summary>期限の何分前にそのセッションへ知らせるか（Z-08）。例 <c>10,1</c>（既定）。空なら前もって知らせない。</summary>
    public string TimeLimitWarnMinutes { get; set; } = "10,1";

    /// <summary>時間の制限をかけない利用者・グループ（Z-08）。<c>DOMAIN\user</c>・<c>user</c>・グループの名前を , か ; で区切る。管理者の保守用。</summary>
    public string TimeLimitExemptUsers { get; set; } = "";

    /// <summary>ファイルのコピーの記録（Z-09）で、SHA-256 を計算するファイルの大きさの上限（MB）。超えたら「大きいので省いた」と書く。0 以下なら計算しない。</summary>
    public int FileCopyHashMaxMB { get; set; } = FileCopySettings.DefaultHashMaxMB;

    /// <summary>
    /// 持ちこみ（手元の PC から貼ったファイル）を見るフォルダーに足すもの（Z-09。; で区切る。%USERPROFILE% などはそのセッションの利用者で読む）。
    /// その利用者のデスクトップ・ドキュメント・ダウンロードはいつも見る。
    /// </summary>
    public string FileCopyWatchFolders { get; set; } = "";

    /// <summary>クリップボードに手元の PC のファイルが入ってから、この分のうちに同じ名前のファイルができたら「持ちこみ」とする（Z-09）。</summary>
    public int FileCopyMatchMinutes { get; set; } = FileCopySettings.DefaultMatchMinutes;
}
