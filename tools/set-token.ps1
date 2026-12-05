<#
.SYNOPSIS
  Exment の API のトークンを DPAPI（LocalMachine）で守って appsettings.json に書く。管理者の PowerShell で実行すること。
.DESCRIPTION
  入力は画面に出さない（Read-Host -AsSecureString）。守った値を ZRG:ExmentApiTokenProtected（base64）に書き、
  平文の ZRG:ExmentApiToken があれば消す。トークンの値は画面にもログにも出さない。
  書いたあとでサービスを再起動する（Restart-Service ZRGAgent）。
  守り方（追加のエントロピー）は ZRGAgent の DpapiMachineProtector と同じ。変えるときは両方。
  ZRGAgent の TokenProtection（DPAPI、LocalMachine）と同じ形で守る。
.EXAMPLE
  .\tools\set-token.ps1
  .\tools\set-token.ps1 -ConfigPath D:\ZRG\appsettings.json
#>
param(
    [string]$ConfigPath = 'C:\ZRG\appsettings.json',
    # 試すとき・ほかのスクリプトから渡すとき用。ふだんは付けない（聞かれる）
    [SecureString]$Token
)

$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]'Administrator')) {
    Write-Error '管理者権限で実行してください。'
    return
}

if (-not (Test-Path $ConfigPath)) {
    Write-Error "設定ファイルがありません: $ConfigPath（先に tools\install.ps1 で置く）"
    return
}

Add-Type -AssemblyName System.Security

if (-not $Token) {
    $Token = Read-Host -Prompt 'Exment の API のトークン（画面には出ません）' -AsSecureString
}
if ($Token.Length -eq 0) {
    Write-Error 'トークンが空です。何も変えていません。'
    return
}

$bstr = [IntPtr]::Zero
$plainBytes = $null
try {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Token)
    $plainBytes = [Text.Encoding]::UTF8.GetBytes([Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr))
    $entropy = [Text.Encoding]::UTF8.GetBytes('ZRGAgent.ExmentApiToken.v1')
    $protected = [Security.Cryptography.ProtectedData]::Protect(
        $plainBytes, $entropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    $protectedBase64 = [Convert]::ToBase64String($protected)
}
finally {
    if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if ($plainBytes) { [Array]::Clear($plainBytes, 0, $plainBytes.Length) }
}

$config = Get-Content -Raw -Encoding UTF8 $ConfigPath | ConvertFrom-Json
if (-not $config.ZRG) {
    $config | Add-Member -NotePropertyName ZRG -NotePropertyValue ([pscustomobject]@{})
}
$config.ZRG.PSObject.Properties.Remove('ExmentApiToken')
if ($config.ZRG.PSObject.Properties['ExmentApiTokenProtected']) {
    $config.ZRG.ExmentApiTokenProtected = $protectedBase64
} else {
    $config.ZRG | Add-Member -NotePropertyName ExmentApiTokenProtected -NotePropertyValue $protectedBase64
}

$json = $config | ConvertTo-Json -Depth 20
$tmp = "$ConfigPath.tmp"
[IO.File]::WriteAllText($tmp, $json + [Environment]::NewLine, (New-Object Text.UTF8Encoding $false))
Move-Item -LiteralPath $tmp -Destination $ConfigPath -Force

Write-Host "トークンを守って書きました: $ConfigPath（ZRG:ExmentApiTokenProtected）"
Write-Host 'サービスを再起動してください: Restart-Service ZRGAgent'
