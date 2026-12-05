using ZRGMonitor;

// 引数: ZRGMonitor.exe <sessionId> <pipeName> [captureIntervalSec] [notice] [fileCopy]
// pipeName: 記録を送るパイプ（ZRGAgent が作る \\.\pipe\ZRG-Record-<番号>）。記録はファイルに書かず、ここに送る（Z-10 の 2 段目）。
// notice: 記録される人への通知の文（Agent が作る。Z-03）。ないときは記録しない。
// fileCopy: ファイルのコピーの記録の設定（Agent が作る。Z-09）。ないときは既定（SHA-256 は 200 MB まで・照らすのは 30 分）。
// ZRGMonitor.exe --logon-verify <sessionId> <pipeName>: ログオンの確かめ（Z-12 の (b)）の窓だけを出す（記録はしない。Agent が起動する）。
if (args.Length > 0 && args[0] == "--logon-verify")
{
    LogonVerifyApp.Run(args[1..]);
    return;
}

if (args.Length < 2)
{
    Console.Error.WriteLine("Usage: ZRGMonitor <sessionId> <pipeName> [captureIntervalSec] [notice]");
    return;
}

var sessionId = args[0];
var pipeName = args[1];
using var records = new RecordPipeClient(pipeName);
if (!records.TryConnect(out var connectError))
{
    // サービスに送れなければ記録しない（利用者が書ける場所に残さない）
    Console.Error.WriteLine($"記録のパイプ {pipeName} に接続できません（記録しません）: {connectError}");
    return;
}

try
{
    var captureInterval = args.Length > 2 && int.TryParse(args[2], out var sec) ? sec : 10;
    Console.WriteLine($"ZRGMonitor 起動: Session={sessionId}, Pipe={pipeName}, Interval={captureInterval}s");

    // 記録の前に、そのセッションの人に知らせる。知らせられなければ記録しない（Z-03）
    void LogNotice(string message)
    {
        Console.WriteLine($"  {message}");
        records.Append("notice.log", $"{DateTime.Now:o}\t{message}{Environment.NewLine}");
    }
    if (!NoticeGate.TryNotify(args.Length > 3 ? args[3] : null, new NoticeFormPresenter(LogNotice), LogNotice))
        return;

    using var keyLog = new RecordLogWriter(records, "keyboard.log");
    using var keyHook = new KeyboardHook(keyLog);
    Console.WriteLine("  キーボードフック: OK");

    // ファイルのコピーの記録（Z-09）: クリップボードのファイル（持ち出し・持ちこみ）・持ちこみでできたファイル・リダイレクトのドライブ
    var fileCopySettings = FileCopySettings.Decode(args.Length > 4 ? args[4] : null);
    using var fileCopyLog = new RecordLogWriter(records, FileCopyLog.LogName);
    var fileCopy = FileCopyRecorder.CreateDefault(fileCopyLog, fileCopySettings);
    var folders = PasteFolders.Resolve(PasteFolderWatcher.DefaultFolders(), fileCopySettings.WatchFolders, Directory.Exists,
        Environment.ExpandEnvironmentVariables);
    using var pasteWatcher = new PasteFolderWatcher(folders, fileCopy.OnFileCreated);
    Console.WriteLine($"  持ちこみの見張り: {string.Join(", ", pasteWatcher.Folders)}");
    var drives = new RedirectedDriveRecorder(new TsClientDriveSource(), SystemClock.Instance, fileCopyLog);
    using var driveTimer = new System.Threading.Timer(_ =>
    {
        try { drives.Check(); }
        catch (Exception ex) { Console.Error.WriteLine($"リダイレクトのドライブを読めません: {ex.Message}"); }
    }, null, TimeSpan.Zero, RedirectedDriveRecorder.Interval);

    using var clipLog = new RecordLogWriter(records, "clipboard.log");
    using var clipboard = new ClipboardWatcher(clipLog, fileCopy);
    Console.WriteLine("  クリップボード監視: OK");

    using var screen = new ScreenCapture(records.SendFile, captureInterval);
    screen.Start();
    Console.WriteLine("  画面キャプチャ: OK");
    Console.WriteLine("監視中... (終了するには Ctrl+C)");

    System.Windows.Forms.Application.Run();
}
catch (Exception ex)
{
    Console.Error.WriteLine($"エラー: {ex}");
    records.Append("monitor_error.log", $"{DateTime.Now:o}\n{ex}\n");
}
