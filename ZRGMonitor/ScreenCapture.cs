using System.Drawing;
using System.Drawing.Imaging;
using System.Security.Cryptography;

namespace ZRGMonitor;

internal sealed class ScreenCapture : IDisposable
{
    private readonly Action<string, byte[]> _save;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly long _jpegQuality;
    private byte[]? _prevHash;

    /// <summary><paramref name="save"/> は（名前 screenshots/日時.jpg、jpg の中身）を受ける（Z-10 からはパイプでサービスに送る）。</summary>
    public ScreenCapture(Action<string, byte[]> save, int intervalSeconds, int jpegQuality = 40)
    {
        _save = save;
        _jpegQuality = jpegQuality;

        _timer = new System.Windows.Forms.Timer { Interval = intervalSeconds * 1000 };
        _timer.Tick += (_, _) => Capture();
    }

    public void Start() => _timer.Start();

    private void Capture()
    {
        try
        {
            var bounds = System.Windows.Forms.Screen.PrimaryScreen!.Bounds;
            using var bmp = new Bitmap(bounds.Width, bounds.Height);
            using (var g = Graphics.FromImage(bmp))
                g.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);

            var hash = ComputeHash(bmp);
            if (_prevHash != null && hash.AsSpan().SequenceEqual(_prevHash))
                return;

            _prevHash = hash;

            var encoder = ImageCodecInfo.GetImageEncoders()
                .First(c => c.FormatID == ImageFormat.Jpeg.Guid);
            var param = new EncoderParameters(1)
            {
                Param = { [0] = new EncoderParameter(Encoder.Quality, _jpegQuality) }
            };

            using var jpg = new MemoryStream();
            bmp.Save(jpg, encoder, param);
            _save($"screenshots/{DateTime.Now:yyyyMMdd_HHmmss}.jpg", jpg.ToArray());
        }
        catch
        {
            // キャプチャ失敗は無視（画面ロック中など）
        }
    }

    private static byte[] ComputeHash(Bitmap bmp)
    {
        var rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
        var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, bmp.PixelFormat);
        try
        {
            var size = Math.Abs(data.Stride) * data.Height;
            var bytes = new byte[size];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, bytes, 0, size);
            return SHA256.HashData(bytes);
        }
        finally
        {
            bmp.UnlockBits(data);
        }
    }

    public void Dispose() => _timer.Dispose();
}
