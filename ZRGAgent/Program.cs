using Microsoft.Extensions.Options;
using ZRGAgent;

// ZRGAgent.exe --restore-firewall: 無効にした Windows の「リモート デスクトップ」の規則を戻す（Z-19。uninstall.ps1 から。管理者で）
if (args.Contains("--restore-firewall", StringComparer.OrdinalIgnoreCase))
{
    using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole());
    var restoreLogger = loggerFactory.CreateLogger("ZRGAgent.Firewall");
    try
    {
        new DefaultRdpRules(new WindowsDefaultRuleStore(), new FileDisabledRuleState(FileDisabledRuleState.DefaultPath), restoreLogger).Restore();
        return 0;
    }
    catch (Exception ex)
    {
        restoreLogger.LogError("規則を戻せませんでした: {Error}", ex.Message);
        return 1;
    }
}

// ZRGAgent.exe --verify <フォルダー> [--digest <連番>:<ハッシュ>]: 記録の鎖を確かめる（Z-10 の 2 段目。管理者で）。0: 問題なし、2: 見つかった、1: 調べられない
if (args.Contains("--verify", StringComparer.OrdinalIgnoreCase))
    return RecordVerifier.RunCommand(args, Console.Out);

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "ZRGAgent");

// appsettings.json に平文のトークンが残っていたら、守って書きかえる（Z-02）。ログは host ができてから出す。
ISecretProtector protector = new DpapiMachineProtector();
var settingsPath = Path.Combine(builder.Environment.ContentRootPath, "appsettings.json");
Exception? migrateError = null;
var migrated = false;
try
{
    migrated = TokenProtection.MigrateFile(settingsPath, protector);
    if (migrated) ((IConfigurationRoot)builder.Configuration).Reload();
}
catch (Exception ex)
{
    migrateError = ex;
}

builder.Services.Configure<ZrgOptions>(builder.Configuration.GetSection(ZrgOptions.Section));
builder.Services.PostConfigure<ZrgOptions>(o => o.ExmentApiToken = TokenProtection.Resolve(o, protector));
builder.Services.AddHttpClient();
builder.Services.AddSingleton<INetshRunner, NetshRunner>();
builder.Services.AddSingleton<FirewallService>();
builder.Services.AddSingleton<RdpSessionMonitor>();
builder.Services.AddHostedService<Worker>();

var host = builder.Build();

var secretLogger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("ZRGAgent.Secrets");
if (migrated)
    secretLogger.LogInformation("appsettings.json の ExmentApiToken を保護しました（ExmentApiTokenProtected に移し、平文を削除しました）");
if (migrateError != null)
    secretLogger.LogWarning("appsettings.json の ExmentApiToken を保護できませんでした（平文のまま使います）: {Error}", migrateError.GetType().Name);

// 守ったトークンが戻せないときは、理由（値は出さない）をログに出して止まる。
try
{
    _ = host.Services.GetRequiredService<IOptions<ZrgOptions>>().Value;
}
catch (SecretProtectionException ex)
{
    secretLogger.LogCritical("{Message}", ex.Message);
    host.Dispose();
    return 1;
}

host.Run();
return 0;
