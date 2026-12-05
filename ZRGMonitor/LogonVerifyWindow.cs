using System.IO.Pipes;

namespace ZRGMonitor;

/// <summary>
/// ログオンの確かめ（Z-12 の (b)）でサービスと話す部分。パイプ（\\.\pipe\ZRG-Verify-&lt;番号&gt;）につなぎ、聞いて答えを受ける。
/// 判定はサービスがする（ここは 6 桁を渡すだけ）。つなげない・切れたら null（窓は「サービスにつなげない」と見せる）。
/// </summary>
internal sealed class LogonVerifyClient(Func<Stream> connect) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Stream? _stream;

    /// <summary>本物: 名前つきパイプにつなぐ（5 秒待つ）。</summary>
    public static LogonVerifyClient ForPipe(string pipeName) => new(() =>
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            pipe.Connect(5000);
            return pipe;
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    });

    public async Task<LogonVerifyResponse?> AskAsync(LogonVerifyRequest request, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    if (_stream == null)
                    {
                        _stream = connect();
                        await _stream.WriteAsync(LogonVerifyProtocol.Magic.ToArray(), ct);
                    }
                    await LogonVerifyProtocol.WriteAsync(_stream, request, ct);
                    var response = await LogonVerifyProtocol.ReadAsync<LogonVerifyResponse>(_stream, ct);
                    if (response != null) return response;
                }
                catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException or InvalidDataException or ObjectDisposedException)
                {
                }
                _stream?.Dispose();
                _stream = null;
                // コードは 1 回しか送らない（送りなおして、2 回と数えられないように）。状態を聞くのは 1 回だけつなぎなおす
                if (request.Type == LogonVerifyProtocol.TypeCode) break;
            }
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _stream?.Dispose();
        _gate.Dispose();
    }
}

/// <summary>窓に出す文（テストのため窓から分けた）。</summary>
internal static class LogonVerifyText
{
    public const string Title = "ZRG: ログオンの確認";

    public const string Prompt =
        "この接続を続けるには、認証アプリ（Google Authenticator・Microsoft Authenticator など）の「ZRG」の 6 桁を入力してください。\n" +
        "時間のうちに確認できないと、管理者の決まりにより、この接続を切断するか、管理者に通知します。";

    /// <summary>答えから、窓の下に出す文。</summary>
    public static string Describe(LogonVerifyResponse? r)
    {
        if (r == null) return "サービスに接続できません。少し待ってもう一度入力してください。";
        var tail = r.Status switch
        {
            LogonVerifyStatus.Pending or LogonVerifyStatus.Wrong or LogonVerifyStatus.Unavailable or LogonVerifyStatus.Busy
                => $"（あと {r.AttemptsLeft} 回）",
            _ => "",
        };
        return r.Message + tail;
    }

    /// <summary>残りの秒の文。</summary>
    public static string Remaining(int seconds) => seconds > 0 ? $"残り {seconds} 秒" : "時間が過ぎました";
}

/// <summary>
/// 確かめの窓（いちばん前に出す）。6 桁を入れて「確かめる」を押すと、サービスに渡して答えを見せる。
/// 通った・通らなかったら、少し見せてから閉じる。確かめの途中は、閉じるボタンでは閉じない（閉じても判定は変わらない。時間で通らなかったものになる）。
/// </summary>
internal sealed class LogonVerifyForm : Form
{
    private readonly LogonVerifyClient _client;
    private readonly TextBox _code;
    private readonly Button _ok;
    private readonly Label _status;
    private readonly Label _remaining;
    private readonly System.Windows.Forms.Timer _tick = new() { Interval = 1000 };
    private DateTime _deadline;
    private bool _final;

    public LogonVerifyForm(LogonVerifyClient client)
    {
        _client = client;
        Text = LogonVerifyText.Title;
        TopMost = true;
        ShowInTaskbar = true;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(16);

        var layout = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
        };
        layout.Controls.Add(new Label
        {
            Text = LogonVerifyText.Prompt.Replace("\n", Environment.NewLine),
            AutoSize = true,
            MaximumSize = new Size(520, 0),
            Margin = new Padding(0, 0, 0, 12),
        });
        _code = new TextBox
        {
            MaxLength = 6,
            Width = 160,
            Font = new Font(FontFamily.GenericMonospace, 18f),
            TextAlign = HorizontalAlignment.Center,
        };
        _code.KeyPress += (_, e) => e.Handled = !char.IsControl(e.KeyChar) && e.KeyChar is not (>= '0' and <= '9');
        layout.Controls.Add(_code);
        _ok = new Button { Text = "確認", AutoSize = true, Margin = new Padding(0, 8, 0, 8) };
        _ok.Click += async (_, _) => await SubmitAsync();
        layout.Controls.Add(_ok);
        _status = new Label { AutoSize = true, MaximumSize = new Size(520, 0) };
        _remaining = new Label { AutoSize = true, ForeColor = Color.DimGray };
        layout.Controls.Add(_status);
        layout.Controls.Add(_remaining);
        Controls.Add(layout);
        AcceptButton = _ok;

        _deadline = DateTime.UtcNow.AddSeconds(60);
        _tick.Tick += (_, _) => ShowRemaining();
        Shown += async (_, _) =>
        {
            Activate();
            _code.Focus();
            Show(await _client.AskAsync(new LogonVerifyRequest(LogonVerifyProtocol.TypeStatus), CancellationToken.None));
            _tick.Start();
        };
        FormClosing += (_, e) =>
        {
            if (!_final && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
        };
    }

    private async Task SubmitAsync()
    {
        if (_final) return;
        var code = _code.Text.Trim();
        if (!LogonVerifyProtocol.IsCode(code))
        {
            _status.Text = "数字 6 桁を入力してください。";
            return;
        }
        _ok.Enabled = false;
        _status.Text = "確認しています…";
        try
        {
            Show(await _client.AskAsync(new LogonVerifyRequest(LogonVerifyProtocol.TypeCode, code), CancellationToken.None));
        }
        finally
        {
            _code.Clear();
            if (!_final) _ok.Enabled = true;
            _code.Focus();
        }
    }

    private void Show(LogonVerifyResponse? r)
    {
        _status.Text = LogonVerifyText.Describe(r);
        if (r == null) return;
        if (r.SecondsLeft > 0) _deadline = DateTime.UtcNow.AddSeconds(r.SecondsLeft);
        if (!LogonVerifyStatus.IsFinal(r.Status))
        {
            ShowRemaining();
            return;
        }
        _final = true;
        _tick.Stop();
        _ok.Enabled = false;
        _code.Enabled = false;
        _remaining.Text = "";
        // 見せてから閉じる（サービスも少しあとで窓を止める）
        var close = new System.Windows.Forms.Timer { Interval = 3000 };
        close.Tick += (_, _) =>
        {
            close.Stop();
            Close();
        };
        close.Start();
    }

    private void ShowRemaining()
    {
        if (_final) return;
        _remaining.Text = LogonVerifyText.Remaining(Math.Max(0, (int)Math.Ceiling((_deadline - DateTime.UtcNow).TotalSeconds)));
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _tick.Dispose();
        base.Dispose(disposing);
    }
}

/// <summary>ZRGMonitor.exe --logon-verify &lt;sessionId&gt; &lt;pipeName&gt;: 確かめの窓だけを出す（記録はしない）。</summary>
internal static class LogonVerifyApp
{
    public static void Run(string[] args)
    {
        if (args.Length < 2 || !args[1].StartsWith(LogonVerifyProtocol.PipePrefix, StringComparison.Ordinal))
        {
            Console.Error.WriteLine("Usage: ZRGMonitor --logon-verify <sessionId> <pipeName>");
            return;
        }
        var thread = new Thread(() =>
        {
            Application.EnableVisualStyles();
            using var client = LogonVerifyClient.ForPipe(args[1]);
            using var form = new LogonVerifyForm(client);
            Application.Run(form);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
    }
}
