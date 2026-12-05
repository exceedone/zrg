<#
.SYNOPSIS
  ZRG Agent をアンインストールする。管理者権限の PowerShell で実行すること。
.EXAMPLE
  .\tools\uninstall.ps1
  .\tools\uninstall.ps1 -InstallDir D:\ZRG -KeepLogs
#>
param(
    [string]$InstallDir = 'C:\ZRG',
    [switch]$KeepLogs
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'ZRGAgent'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]'Administrator')) {
    Write-Error '管理者権限で実行してください。'
    return
}

# サービス停止・削除
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -eq 'Running') {
        Write-Host "$ServiceName を停止しています..."
        Stop-Service $ServiceName -Force
        Start-Sleep -Seconds 2
    }
    Write-Host "$ServiceName を削除しています..."
    sc.exe delete $ServiceName | Out-Null
}

# ZRGMonitor 停止
Stop-Process -Name ZRGMonitor -Force -ErrorAction SilentlyContinue

# 無効にした Windows の「リモート デスクトップ」の受信の規則を戻す（Z-19）。
# サービスを止めたときにも戻すが、落ちていたときのために、ここでももう一度（覚えたものがなければ何もしない）
$agentExe = Join-Path $InstallDir 'ZRGAgent.exe'
if (Test-Path $agentExe) {
    Write-Host "Windows の「リモート デスクトップ」の規則を戻しています..."
    & $agentExe --restore-firewall
    if ($LASTEXITCODE -ne 0) {
        Write-Warning '規則を戻せませんでした。セキュリティが強化された Windows Defender ファイアウォールで「リモート デスクトップ」の受信の規則を有効にしてください。'
    }
}

# ZRG の Firewall の規則（ZRG-RDP-Allow-<IP>・ZRG-RDP-Block-<IP>・前の版の ZRG-RDP-Block）を消す
Write-Host "Firewall ルールを削除しています..."
Get-NetFirewallRule -DisplayName 'ZRG-RDP-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

# ファイル削除
if (Test-Path $InstallDir) {
    if ($KeepLogs) {
        Write-Host "ログを残してファイルを削除しています..."
        Get-ChildItem $InstallDir -Exclude 'logs' | Remove-Item -Recurse -Force -Confirm:$false
    } else {
        Write-Host "$InstallDir を削除しています..."
        Remove-Item $InstallDir -Recurse -Force -Confirm:$false
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Yellow
Write-Host " ZRG Agent アンインストール完了" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow
if ($KeepLogs) {
    Write-Host "  ログは $InstallDir\logs に残しました"
}
