using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// netsh の代わり。渡された引数を覚え、規則の名前ごとに「ある・ない」を覚える（本物の Firewall に触らない）。
/// </summary>
internal sealed partial class FakeNetsh : INetshRunner
{
    public List<string> Calls { get; } = [];

    /// <summary>いまある規則の名前。</summary>
    public HashSet<string> ExistingRules { get; } = [];

    /// <summary>前の版の「すべてのアドレスを block」の規則がもうあるか。</summary>
    public bool LegacyBlockRuleExists
    {
        get => ExistingRules.Contains(FirewallRules.LegacyBlockRuleName);
        set
        {
            if (value) ExistingRules.Add(FirewallRules.LegacyBlockRuleName);
            else ExistingRules.Remove(FirewallRules.LegacyBlockRuleName);
        }
    }

    /// <summary>add・delete の終了コード。</summary>
    public int ExitCode { get; set; }

    /// <summary>add rule を渡された回数。</summary>
    public int AddCount => Calls.Count(c => c.StartsWith("advfirewall firewall add rule", StringComparison.Ordinal));

    [GeneratedRegex("name=\"([^\"]*)\"")]
    private static partial Regex RuleNameArg();

    [GeneratedRegex("description=\"([^\"]*)\"")]
    private static partial Regex DescriptionArg();

    /// <summary>規則の説明（Description）。</summary>
    public Dictionary<string, string> Descriptions { get; } = [];

    /// <summary>いまある規則を、COM で読んだ形にする（承認の規則を読むテスト用。受信・allow）。</summary>
    public List<FirewallRuleInfo> ToRuleInfos() =>
        ExistingRules.Select(n => new FirewallRuleInfo(n, true, true, 6, "3389", "", 7, Description: Descriptions.GetValueOrDefault(n, ""))).ToList();

    public (int ExitCode, string Output) Run(string arguments)
    {
        Calls.Add(arguments);
        var name = RuleNameArg().Match(arguments).Groups[1].Value;
        if (arguments.StartsWith("advfirewall firewall show rule", StringComparison.Ordinal))
        {
            return ExistingRules.Contains(name)
                ? (0, $"規則名:                             {name}\r\n")
                : (1, "指定された条件に一致する規則はありません。\r\n");
        }
        if (ExitCode == 0)
        {
            var description = DescriptionArg().Match(arguments);
            if (arguments.StartsWith("advfirewall firewall add rule", StringComparison.Ordinal))
            {
                ExistingRules.Add(name);
                if (description.Success) Descriptions[name] = description.Groups[1].Value;
            }
            else if (arguments.StartsWith("advfirewall firewall delete rule", StringComparison.Ordinal))
            {
                ExistingRules.Remove(name);
                Descriptions.Remove(name);
            }
            else if (arguments.StartsWith("advfirewall firewall set rule", StringComparison.Ordinal) && description.Success)
            {
                Descriptions[name] = description.Groups[1].Value;
            }
        }
        return (ExitCode, "OK.\r\n");
    }

    public static FirewallService CreateService(FakeNetsh netsh, int port = 3389) =>
        new(NullLogger<FirewallService>.Instance, Options.Create(new ZrgOptions { RdpPort = port }), netsh);
}
