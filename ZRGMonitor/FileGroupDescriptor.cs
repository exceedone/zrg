using System.Buffers.Binary;
using System.Text;

namespace ZRGMonitor;

/// <summary>クリップボードの仮想のファイル 1 つ（FILEDESCRIPTORW から読んだもの）。Name は「フォルダー\ファイル」のような相対の名前のこともある。</summary>
internal sealed record VirtualFile(string Name, long? Size, DateTime? Modified, bool IsFolder);

/// <summary>
/// クリップボードの <c>FileGroupDescriptorW</c>（FILEGROUPDESCRIPTORW）をバイト列から読む（Z-09）。
/// RDP で手元の PC のファイルをコピーすると、サーバーのクリップボードにはこの形（名前・大きさ・日時）で現れ、中身（FileContents）は貼るときに来る。
/// 形: UINT cItems のあとに FILEDESCRIPTORW（592 バイト）が cItems 個。
///   FILEDESCRIPTORW: dwFlags(4) clsid(16) sizel(8) pointl(8) dwFileAttributes(4) ftCreationTime(8) ftLastAccessTime(8)
///   ftLastWriteTime(8) nFileSizeHigh(4) nFileSizeLow(4) cFileName(WCHAR 260)
/// </summary>
internal static class FileGroupDescriptor
{
    public const string FormatName = "FileGroupDescriptorW";
    public const int DescriptorSize = 592;
    private const int MaxItems = 100_000;

    private const uint FD_ATTRIBUTES = 0x00000004;
    private const uint FD_WRITESTIME = 0x00000020;
    private const uint FD_FILESIZE = 0x00000040;
    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;

    private const int OffFlags = 0;
    private const int OffAttributes = 36;
    private const int OffWriteTime = 56;
    private const int OffSizeHigh = 64;
    private const int OffSizeLow = 68;
    private const int OffName = 72;
    private const int NameChars = 260;

    /// <summary>読む。形がおかしい（短い・数が合わない）ときは、読めたところまで（先頭の 4 バイトもなければ空）。</summary>
    public static List<VirtualFile> Parse(ReadOnlySpan<byte> data)
    {
        var list = new List<VirtualFile>();
        if (data.Length < 4) return list;
        var count = BinaryPrimitives.ReadUInt32LittleEndian(data);
        if (count > MaxItems) count = MaxItems;
        for (var i = 0; i < count; i++)
        {
            var start = 4 + i * DescriptorSize;
            if (start + DescriptorSize > data.Length) break;
            var d = data.Slice(start, DescriptorSize);
            var flags = BinaryPrimitives.ReadUInt32LittleEndian(d[OffFlags..]);

            var name = ReadName(d.Slice(OffName, NameChars * 2));
            if (name.Length == 0) continue;

            var isFolder = (flags & FD_ATTRIBUTES) != 0
                && (BinaryPrimitives.ReadUInt32LittleEndian(d[OffAttributes..]) & FILE_ATTRIBUTE_DIRECTORY) != 0;

            long? size = null;
            if ((flags & FD_FILESIZE) != 0 && !isFolder)
            {
                var hi = BinaryPrimitives.ReadUInt32LittleEndian(d[OffSizeHigh..]);
                var lo = BinaryPrimitives.ReadUInt32LittleEndian(d[OffSizeLow..]);
                size = (long)(((ulong)hi << 32) | lo);
                if (size < 0) size = null;
            }

            DateTime? modified = null;
            if ((flags & FD_WRITESTIME) != 0)
            {
                var ft = BinaryPrimitives.ReadInt64LittleEndian(d[OffWriteTime..]);
                if (ft > 0 && ft < DateTime.MaxValue.ToFileTimeUtc()) modified = DateTime.FromFileTimeUtc(ft).ToLocalTime();
            }

            list.Add(new VirtualFile(name, size, modified, isFolder));
        }
        return list;
    }

    private static string ReadName(ReadOnlySpan<byte> raw)
    {
        var len = 0;
        while (len + 1 < raw.Length && (raw[len] != 0 || raw[len + 1] != 0)) len += 2;
        return Encoding.Unicode.GetString(raw[..len]);
    }

    /// <summary>テスト用に組み立てる（Parse の逆）。</summary>
    public static byte[] Build(IReadOnlyList<VirtualFile> files)
    {
        var buf = new byte[4 + files.Count * DescriptorSize];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, (uint)files.Count);
        for (var i = 0; i < files.Count; i++)
        {
            var f = files[i];
            var d = buf.AsSpan(4 + i * DescriptorSize, DescriptorSize);
            var flags = FD_ATTRIBUTES | 0x80000000u /* FD_UNICODE */;
            BinaryPrimitives.WriteUInt32LittleEndian(d[OffAttributes..], f.IsFolder ? FILE_ATTRIBUTE_DIRECTORY : 0x20u);
            if (f.Size is { } size)
            {
                flags |= FD_FILESIZE;
                BinaryPrimitives.WriteUInt32LittleEndian(d[OffSizeHigh..], (uint)((ulong)size >> 32));
                BinaryPrimitives.WriteUInt32LittleEndian(d[OffSizeLow..], (uint)((ulong)size & 0xFFFFFFFF));
            }
            if (f.Modified is { } m)
            {
                flags |= FD_WRITESTIME;
                BinaryPrimitives.WriteInt64LittleEndian(d[OffWriteTime..], m.ToFileTimeUtc());
            }
            BinaryPrimitives.WriteUInt32LittleEndian(d[OffFlags..], flags);
            var name = Encoding.Unicode.GetBytes(f.Name.Length > NameChars - 1 ? f.Name[..(NameChars - 1)] : f.Name);
            name.CopyTo(d[OffName..]);
        }
        return buf;
    }
}
