using System.Text;
using Microsoft.Extensions.Configuration;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-11 5.2: ゲートウェイの役を足す前の appsettings.json（main の形。<c>Role</c>・<c>GatewayRecheckMinutes</c> がない）を
/// そのまま使っても、今までどおりの動き（Endpoint・定期の見直しなし）になること。PR #43 の「実機で確かめること」の
/// 「設定に Role がない古い appsettings でも今までどおり」のうち、設定の読み方の部分を手元で確かめる。
/// 読み方は Program.cs と同じ（<c>GetSection(ZrgOptions.Section)</c> を <see cref="ZrgOptions"/> に結びつける）。
/// </summary>
public class GatewayLegacySettingsTests
{
    // main（ゲートウェイの役の前）の ZRGAgent/appsettings.json の "ZRG" の部分（2026-12-03 時点）
    private const string LegacyAppSettings = """
        {
          "ZRG": {
            "ExmentApiUrl": "",
            "ExmentApiTokenProtected": "",
            "PollIntervalSeconds": 5,
            "RdpPort": 3389,
            "AutoBlockOnStart": false,
            "Mode": "Detect",
            "ApprovalRequiresUser": false,
            "LogonVerification": "Off",
            "LogonVerificationSeconds": 60,
            "LogonVerificationExemptUsers": "",
            "LogonVerificationFailAction": "Disconnect",
            "GatewayAddresses": "",
            "PolicyCheckIntervalMinutes": 60,
            "EnableMonitor": false,
            "MonitorOutputDir": "C:\\ZRG\\logs",
            "CaptureIntervalSeconds": 10,
            "RecordRetentionDays": 90,
            "RecordMaxTotalMB": 10240,
            "RecordActiveMinutes": 60,
            "RecordingNoticeTitle": "",
            "RecordingNoticeMessage": "",
            "AllowedHours": "",
            "MaxSessionMinutes": 0,
            "TimeLimitWarnMinutes": "10,1",
            "TimeLimitExemptUsers": "",
            "FileCopyHashMaxMB": 200,
            "FileCopyWatchFolders": "",
            "FileCopyMatchMinutes": 30
          }
        }
        """;

    private static ZrgOptions Bind(string json)
    {
        var config = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build();
        var options = new ZrgOptions();
        config.GetSection(ZrgOptions.Section).Bind(options);
        return options;
    }

    [Fact]
    public void 古いappsettings_RoleがなくてもEndpointで警告も出ない()
    {
        var options = Bind(LegacyAppSettings);
        Assert.Equal(AgentRole.Endpoint, AgentRoles.Parse(options.Role, out var valid));
        Assert.True(valid);   // 「読めない値」の警告は出さない
    }

    [Fact]
    public void 古いappsettings_定期の見直しはしない()
    {
        var options = Bind(LegacyAppSettings);
        Assert.Equal(TimeSpan.Zero, GatewayRecheckSettings.Parse(options.GatewayRecheckMinutes, out var valid));
        Assert.True(valid);
    }

    [Fact]
    public void 古いappsettings_今までの値はそのまま読める()
    {
        var options = Bind(LegacyAppSettings);
        Assert.Equal("Detect", options.Mode);
        Assert.Equal(3389, options.RdpPort);
        Assert.Equal(5, options.PollIntervalSeconds);
    }

    [Fact]
    public void 今のappsettingsと古いappsettingsで役と見直しが同じ()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        var current = Bind(File.ReadAllText(path));
        var legacy = Bind(LegacyAppSettings);
        Assert.Equal(AgentRoles.Parse(legacy.Role, out _), AgentRoles.Parse(current.Role, out _));
        Assert.Equal(GatewayRecheckSettings.Parse(legacy.GatewayRecheckMinutes, out _), GatewayRecheckSettings.Parse(current.GatewayRecheckMinutes, out _));
    }
}
