namespace ZRGMonitor;

/// <summary>
/// キーを押したときの、前面の窓とフォーカスのある部品のようす（Z-04）。
/// 取れなかったものは空（""・0・null）。
/// </summary>
internal sealed record FocusSnapshot(
    string ProcessName,
    string TopWindowClass,
    string TopWindowTitle,
    string FocusClass,
    long FocusStyle,
    nint FocusHandle,
    bool? UiaIsPassword = null);

/// <summary>判定の結果。<see cref="Field"/> は欄を見分けるもの（フォーカスのある窓のハンドル）。</summary>
internal readonly record struct PasswordVerdict(bool IsPassword, string Reason, nint Field)
{
    public static PasswordVerdict NotPassword(nint field) => new(false, "", field);
}

/// <summary>いまフォーカスのある欄がパスワードの欄か。差しかえられる（テスト）。</summary>
internal interface IPasswordFieldDetector
{
    /// <summary><paramref name="focus"/> が null なのは、前面の窓・フォーカスが取れなかったとき。</summary>
    PasswordVerdict Detect(FocusSnapshot? focus);
}

/// <summary>パスワードの欄かどうかの判定の表（純粋な関数。Z-04）。</summary>
internal static class PasswordFieldRules
{
    /// <summary>Edit の ES_PASSWORD（入力を ● で隠す）。</summary>
    public const long ES_PASSWORD = 0x0020;

    /// <summary>
    /// 資格情報を入れる窓のプロセス（拡張子なし）。この窓に打ったものは、欄にかかわらず記録しない。
    /// CredentialUIBroker: Windows の資格情報の窓（mstsc・ネットワーク ドライブ・Outlook など）。consent: UAC。LogonUI: ログオン・ロック。
    /// </summary>
    public static readonly IReadOnlySet<string> CredentialProcesses =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "CredentialUIBroker", "consent", "LogonUI" };

    /// <summary>Windows 10・11 の資格情報の窓のクラス。</summary>
    public static readonly IReadOnlySet<string> CredentialWindowClasses =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Credential Dialog Xaml Host" };

    /// <summary>mstsc の中の資格情報の窓（古い形）の題名に含まれる語。</summary>
    public static readonly IReadOnlyList<string> MstscCredentialTitles =
        ["資格情報", "Windows セキュリティ", "Windows Security", "Credential"];

    /// <summary>ふつうの Edit（Win32・WinForms・RichEdit）か。これなら ES_PASSWORD で決まり、UIA に聞かない。</summary>
    public static bool IsClassicEdit(string className) =>
        className.Equals("Edit", StringComparison.OrdinalIgnoreCase)
        || className.StartsWith("RichEdit", StringComparison.OrdinalIgnoreCase)
        || className.StartsWith("WindowsForms10.EDIT.", StringComparison.OrdinalIgnoreCase)
        || className.StartsWith("WindowsForms10.RichEdit", StringComparison.OrdinalIgnoreCase);

    public static PasswordVerdict Classify(FocusSnapshot? focus)
    {
        // 取れないときは、安全のほうに倒す（記録しない）
        if (focus == null) return new(true, "前面のウィンドウが取れない", 0);

        var process = StripExe(focus.ProcessName);
        if (CredentialProcesses.Contains(process))
            return new(true, $"資格情報のウィンドウ（{process}）", focus.FocusHandle);

        if (CredentialWindowClasses.Contains(focus.TopWindowClass))
            return new(true, $"資格情報のウィンドウ（{focus.TopWindowClass}）", focus.FocusHandle);

        if (process.Equals("mstsc", StringComparison.OrdinalIgnoreCase)
            && MstscCredentialTitles.Any(t => focus.TopWindowTitle.Contains(t, StringComparison.OrdinalIgnoreCase)))
            return new(true, "資格情報のウィンドウ（mstsc）", focus.FocusHandle);

        if (IsClassicEdit(focus.FocusClass) && (focus.FocusStyle & ES_PASSWORD) != 0)
            return new(true, "ES_PASSWORD", focus.FocusHandle);

        if (focus.UiaIsPassword == true)
            return new(true, "UIA の IsPassword", focus.FocusHandle);

        return PasswordVerdict.NotPassword(focus.FocusHandle);
    }

    /// <summary>
    /// Win32 で決まらないとき（WPF・UWP・ブラウザーなど、ふつうの Edit でない部品）に UIA に聞くか。
    /// ふつうの Edit は ES_PASSWORD で決まるので聞かない。
    /// </summary>
    public static bool NeedsUia(FocusSnapshot focus) => !IsClassicEdit(focus.FocusClass);

    private static string StripExe(string name) =>
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
}

/// <summary>
/// 表で判定し、決まらないときは UIA に聞く（<paramref name="queryUiaIsPassword"/>。テストでは差しかえる）。
/// </summary>
internal sealed class PasswordFieldDetector(Func<bool?> queryUiaIsPassword) : IPasswordFieldDetector
{
    public PasswordVerdict Detect(FocusSnapshot? focus)
    {
        var verdict = PasswordFieldRules.Classify(focus);
        if (verdict.IsPassword || focus == null || !PasswordFieldRules.NeedsUia(focus)) return verdict;

        bool? uia;
        try { uia = queryUiaIsPassword(); }
        catch { uia = null; }
        return PasswordFieldRules.Classify(focus with { UiaIsPassword = uia });
    }
}
