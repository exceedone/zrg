using System.Text;
using System.Text.Json;

namespace ZRGMonitor;

/// <summary>記録される人への通知の文（Z-03）。Agent が引数で渡す（JSON を base64）。</summary>
internal sealed record RecordingNotice(string Title, string Message)
{
    /// <summary>引数から戻す。ない・壊れている・文が空なら false（そのときは記録しない）。</summary>
    public static bool TryDecode(string? argument, out RecordingNotice notice, out string reason)
    {
        notice = new("", "");
        if (string.IsNullOrWhiteSpace(argument))
        {
            reason = "通知の文が渡されていない";
            return false;
        }

        try
        {
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(argument));
            var d = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            var title = d?.GetValueOrDefault("title") ?? "";
            var message = d?.GetValueOrDefault("message") ?? "";
            if (string.IsNullOrWhiteSpace(message))
            {
                reason = "通知の文が空";
                return false;
            }
            notice = new(title, message);
            reason = "";
            return true;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            reason = "通知の文が読めない";
            return false;
        }
    }
}

/// <summary>通知の窓を出す部分。テストでは差しかえる。</summary>
internal interface INoticePresenter
{
    /// <summary>通知の窓を出す（閉じるのは待たない）。出せたら true。</summary>
    bool Show(RecordingNotice notice);
}

/// <summary>
/// 通知を出してから記録を始める（Z-03）。通知の文がない・窓を出せないときは記録しない。
/// 記録は窓が出たときに始める（OK を待たない。OK を押さずにいれば記録されない、にならないように）。
/// </summary>
internal static class NoticeGate
{
    public static bool TryNotify(string? argument, INoticePresenter presenter, Action<string> log)
    {
        if (!RecordingNotice.TryDecode(argument, out var notice, out var reason))
        {
            log($"記録しません: {reason}");
            return false;
        }

        bool shown;
        try
        {
            shown = presenter.Show(notice);
        }
        catch (Exception ex)
        {
            log($"記録しません: 通知のウィンドウを表示できない（{ex.GetType().Name}）");
            return false;
        }

        if (!shown)
        {
            log("記録しません: 通知のウィンドウを表示できない");
            return false;
        }

        log($"通知を表示しました: {notice.Title}");
        return true;
    }
}

/// <summary>本物の通知の窓（いちばん前に出す。OK で閉じる）。</summary>
internal sealed class NoticeFormPresenter(Action<string> log) : INoticePresenter
{
    public bool Show(RecordingNotice notice)
    {
        var form = new NoticeForm(notice);
        form.FormClosed += (_, _) => log("通知のウィンドウが閉じられました（OK）");
        form.Show();
        form.Activate();
        Application.DoEvents();
        return form.IsHandleCreated && form.Visible;
    }

    private sealed class NoticeForm : Form
    {
        public NoticeForm(RecordingNotice notice)
        {
            Text = string.IsNullOrWhiteSpace(notice.Title) ? "ZRG" : notice.Title;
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
            var label = new Label
            {
                Text = notice.Message.Replace("\r\n", "\n").Replace("\n", Environment.NewLine),
                AutoSize = true,
                MaximumSize = new Size(560, 0),
                Margin = new Padding(0, 0, 0, 16),
            };
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, AutoSize = true, Anchor = AnchorStyles.Right };
            ok.Click += (_, _) => Close();
            layout.Controls.Add(label);
            layout.Controls.Add(ok);
            Controls.Add(layout);
            AcceptButton = ok;
        }
    }
}
