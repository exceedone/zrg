<#
.SYNOPSIS
  ZRG Agent をインストールする。管理者権限の PowerShell で実行すること。
.EXAMPLE
  .\tools\install.ps1
  .\tools\install.ps1 -InstallDir D:\ZRG
#>
param(
    [string]$InstallDir = 'C:\ZRG'
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'ZRGAgent'

# 管理者チェック
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]'Administrator')) {
    Write-Error '管理者権限で実行してください。'
    return
}

# 既存サービスの停止
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -eq 'Running') {
        Write-Host "既存の $ServiceName を停止しています..."
        Stop-Service $ServiceName -Force
        Start-Sleep -Seconds 2
    }
    Write-Host "既存の $ServiceName を削除しています..."
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

# ZRGMonitor も停止
Stop-Process -Name ZRGMonitor -Force -ErrorAction SilentlyContinue

$repoRoot = Split-Path $PSScriptRoot
# 配布の zip（Release\release.ps1 で作る zrg_x_x_x\。tools\ の 1 つ上に ZRGAgent.exe がある）から実行したときは、ビルドせずにそのまま置く（Z-15）
$fromPackage = Test-Path (Join-Path $repoRoot 'ZRGAgent.exe')
if ($fromPackage) {
    $agentDir = $repoRoot
    $monitorDir = $repoRoot
    $configSource = Join-Path $repoRoot 'appsettings.json'
} else {
    # ビルド
    Write-Host "ビルド中..."
    dotnet publish "$repoRoot\ZRGAgent" -c Release -o "$repoRoot\publish\ZRGAgent" --nologo -q
    dotnet publish "$repoRoot\ZRGMonitor" -c Release -o "$repoRoot\publish\ZRGMonitor" --nologo -q
    $agentDir = "$repoRoot\publish\ZRGAgent"
    $monitorDir = "$repoRoot\publish\ZRGMonitor"
    $configSource = Join-Path $repoRoot 'ZRGAgent\appsettings.json'
}

# インストール先にコピー
Write-Host "ファイルを $InstallDir にコピー中..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# appsettings*.json は下で扱う（置いた先にもうあるものを上書きしない）。配布の zip の tools\・ReadMe・LICENSE は置かない
Copy-Item "$agentDir\*" $InstallDir -Exclude 'appsettings*.json', 'tools', 'ReadMe_*.txt', 'LICENSE', 'NOTICE' -Force
# ZRGMonitor は exe だけでは動かない（dll・runtimeconfig.json・deps.json も要る）
Copy-Item "$monitorDir\ZRGMonitor.*" $InstallDir -Force

# appsettings.json が初回なら作成（既存は上書きしない）
$configPath = Join-Path $InstallDir 'appsettings.json'
if (-not (Test-Path $configPath)) {
    Copy-Item $configSource $configPath
    Write-Host "設定ファイルを作成しました: $configPath"
} else {
    Write-Host "設定ファイルは既存のものを維持: $configPath"
}

# ログディレクトリ
New-Item -ItemType Directory -Force -Path "$InstallDir\logs" | Out-Null

# サービス登録
$exePath = Join-Path $InstallDir 'ZRGAgent.exe'
Write-Host "サービスを登録しています..."
sc.exe create $ServiceName binPath="$exePath" start=auto displayname="ZRG Agent - Zero-trust RDP Guard" | Out-Null
sc.exe description $ServiceName "RDP/ローカルセッションの監視・制御・記録を行う Zero-trust RDP Guard エージェント" | Out-Null
sc.exe failure $ServiceName reset=86400 actions=restart/5000/restart/10000/restart/30000 | Out-Null

# サービス開始
Write-Host "サービスを開始しています..."
Start-Service $ServiceName

$s = Get-Service $ServiceName
Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host " ZRG Agent インストール完了" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green
Write-Host "  インストール先: $InstallDir"
Write-Host "  サービス状態:   $($s.Status)"
Write-Host "  設定ファイル:   $configPath"
Write-Host "  ログ出力先:     $InstallDir\logs"
Write-Host ""
Write-Host "設定を変更したら: Restart-Service $ServiceName"
Write-Host "アンインストール: .\tools\uninstall.ps1"
