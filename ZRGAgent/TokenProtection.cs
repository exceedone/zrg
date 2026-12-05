using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZRGAgent;

// 秘密の保存（Z-02・Z-13）。DPAPI（ProtectedData、LocalMachine）で守る。
// tools/set-token.ps1 で書いた値も、同じ形なのでそのまま戻せる。

/// <summary>秘密のバイト列を守る・戻す。テストでは差しかえる。</summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plain);
    byte[] Unprotect(byte[] protectedData);
}

/// <summary>
/// DPAPI の LocalMachine（サービスは SYSTEM で動くため）。この PC の上でなら、どのアカウントでも戻せる。
/// なので appsettings.json は管理者と SYSTEM だけが読めるようにしておく。
/// tools/set-token.ps1 も同じ追加のエントロピーを使う（変えるときは両方）。
/// </summary>
public sealed class DpapiMachineProtector : ISecretProtector
{
    internal static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ZRGAgent.ExmentApiToken.v1");

    public byte[] Protect(byte[] plain) =>
        ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] protectedData) =>
        ProtectedData.Unprotect(protectedData, Entropy, DataProtectionScope.LocalMachine);
}

/// <summary>守った値が戻せないとき。メッセージに値は入れない。</summary>
public sealed class SecretProtectionException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>appsettings.json の <c>ZRG:ExmentApiTokenProtected</c>（base64）の読み書き。</summary>
public static class TokenProtection
{
    public const string PlainKey = nameof(ZrgOptions.ExmentApiToken);
    public const string ProtectedKey = nameof(ZrgOptions.ExmentApiTokenProtected);

    public static string ProtectToBase64(string plain, ISecretProtector protector)
    {
        var bytes = Encoding.UTF8.GetBytes(plain);
        try
        {
            return Convert.ToBase64String(protector.Protect(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string UnprotectFromBase64(string base64, ISecretProtector protector)
    {
        byte[] data;
        try
        {
            data = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException ex)
        {
            throw new SecretProtectionException(
                $"{ZrgOptions.Section}:{ProtectedKey} が base64 ではありません。tools/set-token.ps1 で設定しなおしてください。", ex);
        }

        byte[] plain;
        try
        {
            plain = protector.Unprotect(data);
        }
        catch (CryptographicException ex)
        {
            throw new SecretProtectionException(
                $"{ZrgOptions.Section}:{ProtectedKey} を復号できません（壊れている、またはほかの PC で保護したもの）。tools/set-token.ps1 で設定しなおしてください。", ex);
        }

        try
        {
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>
    /// 使うトークンを決める。守った値があればそれを戻す。なければ平文（移しかえに失敗したときだけ残る）。
    /// </summary>
    public static string Resolve(ZrgOptions options, ISecretProtector protector) =>
        !string.IsNullOrWhiteSpace(options.ExmentApiTokenProtected)
            ? UnprotectFromBase64(options.ExmentApiTokenProtected, protector)
            : options.ExmentApiToken;

    /// <summary>
    /// appsettings.json の中身の <c>ZRG:ExmentApiToken</c> に平文があれば、守って <c>ExmentApiTokenProtected</c> に入れ、平文を消す。
    /// 平文がない（空も）ときは null（書きかえない）。JSON のコメントは残らない。
    /// </summary>
    public static string? MigratePlainToken(string json, ISecretProtector protector)
    {
        var root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        }) as JsonObject;
        if (root?[ZrgOptions.Section] is not JsonObject zrg) return null;
        if (zrg[PlainKey] is not JsonValue plainNode || !plainNode.TryGetValue<string>(out var plain)) return null;
        if (string.IsNullOrEmpty(plain)) return null;

        zrg[ProtectedKey] = ProtectToBase64(plain, protector);
        zrg.Remove(PlainKey);

        return root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }) + Environment.NewLine;
    }

    /// <summary>
    /// ファイルの平文を移しかえる。書きかえたら true。読めない・書けないときは例外（呼ぶ側でログに出す）。
    /// </summary>
    public static bool MigrateFile(string path, ISecretProtector protector)
    {
        if (!File.Exists(path)) return false;
        var migrated = MigratePlainToken(File.ReadAllText(path), protector);
        if (migrated == null) return false;

        var tmp = path + ".tmp";
        File.WriteAllText(tmp, migrated, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
        return true;
    }
}
