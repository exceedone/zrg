using System.Text;
using System.Text.Json;

namespace ZRGAgent;

/// <summary>
/// 記録される人への通知の文（Z-03）。ZRGMonitor はそのセッションの人の権限で動き、appsettings.json を読めない
/// （読ませない）ので、Agent が文を引数で渡す（JSON を base64 にしたもの。秘密は入れない）。
/// </summary>
public static class RecordingNotice
{
    public const string DefaultTitle = "ZRG: このセッションは記録されます";

    public const string DefaultMessage =
        "このパソコンの管理者の決まりにより、このセッションの画面・キー入力・クリップボードを記録します。\n" +
        "パスワードの欄に打った文字は記録しません（打った数だけ）。\n" +
        "記録について知りたいことは、このパソコンの管理者に聞いてください。";

    /// <summary>空なら既定の文を使う（通知なしにはしない）。改行は \n。</summary>
    public static (string Title, string Message) Resolve(ZrgOptions options) =>
        (string.IsNullOrWhiteSpace(options.RecordingNoticeTitle) ? DefaultTitle : options.RecordingNoticeTitle.Trim(),
         string.IsNullOrWhiteSpace(options.RecordingNoticeMessage) ? DefaultMessage : options.RecordingNoticeMessage.Trim());

    /// <summary>ZRGMonitor に渡す引数（UTF-8 の JSON を base64）。</summary>
    public static string EncodeArgument(ZrgOptions options)
    {
        var (title, message) = Resolve(options);
        var json = JsonSerializer.Serialize(new Dictionary<string, string> { ["title"] = title, ["message"] = message });
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
    }
}
