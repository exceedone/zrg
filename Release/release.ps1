<#
  ZRG のリリース（ビルド〈dotnet publish〉→ 配布フォルダー → コード署名 → 確認 → zip → サーバーに置く → Releases に保存 → タグ）

  手順は同じフォルダーの README.md を見る。
  バージョン番号の編集・ReadMe と CHANGELOG.md の記載は先に済ませておく（このスクリプトは版を上げない）。

  使い方（Windows PowerShell 5.1）
    すべて続けて（署名できる PC で）
      .\release.ps1
    署名だけ別の PC（USB トークンのある PC）で行う場合
      .\release.ps1 -Step Package     … ビルドして未署名の配布フォルダーと sign_here.cmd を作る
      （配布フォルダーを署名する PC にコピーし、sign_here.cmd を管理者で実行。トークンのパスワードを入力）
      （署名したフォルダーを元の場所に戻す）
      .\release.ps1 -Step Publish     … 確認 → zip → サーバーに置く
    サーバーに置かずに zip まで
      .\release.ps1 -NoUpload
    試しに作るだけ（C:\work\release に書かない）
      .\release.ps1 -Step Package -OutRoot $env:TEMP\zrg-release

  zip を置くサーバーは、このファイルに書かず、環境変数で渡す（置かないときは -NoUpload か、環境変数を設定しない）。
    ZRG_UPLOAD_URL       公開する URL のフォルダー（例: https://example.com/files/）。これがないと zip までで止める
    ZRG_UPLOAD_SSH_HOST  SSH（scp）で置くときのホスト名
    ZRG_UPLOAD_SSH_PORT  そのポート（既定 22）
    ZRG_UPLOAD_SSH_USER  そのユーザー
    ZRG_UPLOAD_SSH_DIR   そのサーバーの置き場所（例: public_html/files/）
    ZRG_UPLOAD_SSH_KEY   SSH の秘密鍵のファイル（例: ~/.ssh/zrg_upload）。パスワードのない鍵なら入力は要らない
    ZRG_UPLOAD_FTP_DIR   SSH を使わない（または -Ftp）ときの FTP の URL（例: ftp://example.com/public_html/files/）
    ZRG_FTP_USER         FTP の "ユーザー:パスワード"（ないときは実行時に入力する。ファイルには保存しない）
    ZRG_RELEASES_REPO    公開した zip を保存する git のリポジトリ（任意。ないときは保存しない）
    ZRG_DOWNLOAD_PAGE    ダウンロードのページの HTML（任意。前の版と比べる・SHA-256 を書きこむ）
  秘密の鍵・パスワードはコピーして配らない（リポジトリにも書かない）。
#>
param(
    [ValidateSet('All', 'Package', 'Sign', 'Publish')]
    [string]$Step = 'All',
    [string]$OutRoot = 'C:\work\release',
    [string]$SignTool = '',
    [switch]$NoUpload,
    [switch]$Ftp,           # 鍵があっても FTP で置く
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot           # ZRG.slnx のあるフォルダー（リポジトリの直下）
$Build = Join-Path $Repo 'publish\release'         # dotnet publish の出力（publish\ は .gitignore にある）
$TimeStampUrl = 'http://timestamp.sectigo.com'
$SignerName = 'Exceedone Co., Ltd.'
# zip を置くサーバー（環境変数で渡す。ヘッダーの説明を見る）
$WebDir = $env:ZRG_UPLOAD_URL
$FtpDir = $env:ZRG_UPLOAD_FTP_DIR
$SshHost = $env:ZRG_UPLOAD_SSH_HOST
$SshPort = if ($env:ZRG_UPLOAD_SSH_PORT) { $env:ZRG_UPLOAD_SSH_PORT } else { '22' }
$SshUser = $env:ZRG_UPLOAD_SSH_USER
$SshDir = $env:ZRG_UPLOAD_SSH_DIR
$SshKey = if ($env:ZRG_UPLOAD_SSH_KEY) { $env:ZRG_UPLOAD_SSH_KEY -replace '^~', $env:USERPROFILE } else { '' }

# 配布の形（install.ps1 が置く C:\ZRG と同じく平らに並べる）:
#   ZRGAgent の publish の出力を丸ごと（Microsoft.Extensions.* などの dll を含む）+ ZRGMonitor.*（ZRGMonitor は exe・dll・runtimeconfig.json・deps.json で動く）
#   + appsettings.json（ひな形。秘密・接続先は空）+ tools\（install・uninstall・set-token）+ LICENSE・NOTICE + ReadMe_ja.txt・ReadMe_en.txt（Release\ に置く）
# .NET 10 のランタイム（.NET Runtime と Windows Desktop Runtime）は入れない（framework-dependent。install.ps1 の dotnet publish と同じ）
$Projects = [ordered]@{ 'ZRGAgent' = 'ZRGAgent\ZRGAgent.csproj'; 'ZRGMonitor' = 'ZRGMonitor\ZRGMonitor.csproj' }
$ExtraFiles = [ordered]@{
    'tools\install.ps1'   = 'tools\install.ps1'
    'tools\uninstall.ps1' = 'tools\uninstall.ps1'
    'tools\set-token.ps1' = 'tools\set-token.ps1'
    'LICENSE'             = 'LICENSE'
    'NOTICE'              = 'NOTICE'
}
$ReadMes = [ordered]@{ 'ReadMe_ja.txt' = 'Release\ReadMe_ja.txt'; 'ReadMe_en.txt' = 'Release\ReadMe_en.txt' }
# 必ず入っているべきもの（ReadMe は Publish の確認で見る）
$Required = @('ZRGAgent.exe', 'ZRGAgent.dll', 'ZRGAgent.runtimeconfig.json', 'ZRGAgent.deps.json',
    'ZRGMonitor.exe', 'ZRGMonitor.dll', 'ZRGMonitor.runtimeconfig.json', 'ZRGMonitor.deps.json',
    'appsettings.json', 'tools\install.ps1', 'tools\uninstall.ps1', 'tools\set-token.ps1', 'LICENSE', 'NOTICE')
# 入れてはいけないもの（相対パスに対するワイルドカード。除いたうえで、入っていたら止まる）
#   appsettings.json そのものは入れるが、中の秘密（ExmentApiToken・ExmentApiTokenProtected）と接続先は空でなければ止まる（Test-Settings）
$Exclude = @(
    'appsettings.*.json',                      # appsettings.Development.json など（開発用・手元の設定）
    'secrets.json', '*.pfx', '*.cer', '*.key', '*.p12', '*.snk',   # 秘密・証明書
    '*.pdb',                                   # デバッグ用
    'zrg-firewall-state.json',                 # 無効にした Windows の RDP の規則の覚え（その PC のもの。Z-19）
    'whitelist.txt',                           # 許可する IP の一覧（その現場のもの）
    'session_*', 'session_*\*', '*\session_*\*', # 記録（画面・キー入力・クリップボード・ファイルのコピー）
    'events_*.log', '*.log', 'logs\*', 'log\*', 'Logs\*',   # 記録・ログ（events_<日付>.log・keyboard.log・clipboard.log・filecopy.log・notice.log・monitor_error.log）
    'manifest.tsv', 'screenshots\*', '*\screenshots\*', '*.jpg',   # 記録の鎖・画面のキャプチャ
    '*.user', '*.suo', 'launchSettings.json', 'TestResults\*'
)
# 署名するもの（自社製。apphost の exe と、中身の dll の両方）。Microsoft の dll は Microsoft の署名があるので署名しない
$SignTargets = @('ZRGAgent.exe', 'ZRGAgent.dll', 'ZRGMonitor.exe', 'ZRGMonitor.dll')
# 自社のプログラムで、バージョンが本体と同じであるべきもの
$VersionTargets = @('ZRGAgent.exe', 'ZRGAgent.dll', 'ZRGMonitor.exe', 'ZRGMonitor.dll')

function Say($msg) { Write-Host ('[' + (Get-Date).ToString('HH:mm:ss') + '] ' + $msg) -ForegroundColor Cyan }
function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

# 本体のバージョンから配布名を決める（1.0.0.0 → zrg_1_0_0）
function Get-PackageName {
    $dll = Join-Path $Build 'ZRGAgent\ZRGAgent.dll'
    if (-not (Test-Path $dll)) { Fail "本体がありません（先に -Step Package）: $dll" }
    $vi = (Get-Item $dll).VersionInfo
    $v = $vi.FileVersion
    while ($v.EndsWith('.0') -and ($v.Split('.').Count -gt 3)) { $v = $v.Substring(0, $v.Length - 2) }
    return @{ Version = $v; Name = 'zrg_' + $v.Replace('.', '_'); Product = $vi.ProductVersion }
}

function Test-Excluded($rel) {
    foreach ($p in $Exclude) { if ($rel -like $p) { return $true } }
    return $false
}

function Find-SignTool {
    if ($SignTool) { return $SignTool }
    $c = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($c) { return $c.FullName }
    $v = 'C:\Program Files (x86)\Microsoft SDKs\ClickOnce\SignTool\signtool.exe'
    if (Test-Path $v) { return $v }
    return $null
}

function Test-Signed($path) {
    $s = Get-AuthenticodeSignature $path
    return ($s.Status -eq 'Valid') -and $s.SignerCertificate -and ($s.SignerCertificate.Subject -like "*$SignerName*") -and $s.TimeStamperCertificate
}

# 配った appsettings.json に秘密・接続先が入っていないこと（ひな形のまま）。問題を文字列の配列で返す
function Test-Settings([string]$dir) {
    $ng = @()
    $path = Join-Path $dir 'appsettings.json'
    if (-not (Test-Path $path)) { return $ng }
    try { $j = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { return @("appsettings.json が JSON として読めない: $($_.Exception.Message)") }
    $z = $j.ZRG
    if ($z) {
        foreach ($k in 'ExmentApiToken', 'ExmentApiTokenProtected', 'ExmentApiUrl') {
            $p = $z.PSObject.Properties[$k]
            # 値は表示しない（秘密のため）
            if ($p -and $p.Value) { $ng += "appsettings.json の ZRG.$k が空でない（ひな形は空にする。値は表示しない）" }
        }
    }
    # 念のため、配布するテキストのすべてで、トークンの項目に値が書いてないか
    foreach ($f in Get-ChildItem $dir -Recurse -File -Include *.json, *.config, *.txt, *.ps1, *.md, *.xml) {
        $t = [IO.File]::ReadAllText($f.FullName)
        if ($t -match '"ExmentApiToken(Protected)?"\s*:\s*"[^"]+"') { $ng += ('トークンの値が書いてある: ' + $f.FullName.Substring($dir.Length + 1) + '（値は表示しない）') }
    }
    return $ng
}

# 入れてはいけないもの・秘密・ないもの・よその dll を調べる（署名・ReadMe の前の確認。Package でも行う）
function Test-Contents([string]$dir) {
    $ng = @()
    $actual = @(Get-ChildItem $dir -Recurse -File | ForEach-Object { $_.FullName.Substring($dir.Length + 1) })
    foreach ($a in $actual) { if (Test-Excluded $a) { $ng += "入れてはいけないファイル: $a" } }
    foreach ($d in Get-ChildItem $dir -Recurse -Directory) { if ($d.Name -like 'session_*') { $ng += "入れてはいけないフォルダー（記録）: $($d.FullName.Substring($dir.Length + 1))" } }
    foreach ($k in $Required) { if ($actual -notcontains $k) { $ng += "ファイルがない: $k" } }
    $ng += Test-Settings $dir
    # 自社の dll 以外は Microsoft の署名があること（知らない dll が NuGet から入ったら止まる）
    foreach ($a in $actual) {
        if ($a -notlike '*.dll' -or $SignTargets -contains $a) { continue }
        $s = Get-AuthenticodeSignature (Join-Path $dir $a)
        if ($s.Status -ne 'Valid' -or -not $s.SignerCertificate -or $s.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') { $ng += "Microsoft の署名がない dll: $a（意図したものか確認し、よければ署名の対象か、この確認を直す）" }
    }
    return @{ NG = $ng; Files = $actual }
}

# ---- ビルド ・ 配布フォルダー ---------------------------------------------------------------------
function Invoke-Package {
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { Fail 'dotnet（.NET 10 SDK）が見つかりません' }
    if (Test-Path $Build) { Remove-Item $Build -Recurse -Force }
    foreach ($k in $Projects.Keys) {
        Say "dotnet publish（Release・win-x64・framework-dependent）: $k"
        # pdb は作らない（作られても下で除き、確認で止まる）
        & dotnet publish (Join-Path $Repo $Projects[$k]) -c Release -r win-x64 --self-contained false -o (Join-Path $Build $k) --nologo -v q `
            -p:DebugType=None -p:DebugSymbols=false
        if ($LASTEXITCODE -ne 0) { Fail "ビルドに失敗しました: $k" }
    }

    $p = Get-PackageName
    $dir = Join-Path $OutRoot $p.Name
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    New-Item -ItemType Directory -Force $dir | Out-Null
    $n = 0; $skipped = @()
    # ZRGAgent: 出力を丸ごと（入れてはいけないものを除く）
    $src = Join-Path $Build 'ZRGAgent'
    foreach ($f in Get-ChildItem $src -Recurse -File) {
        $rel = $f.FullName.Substring($src.Length + 1)
        if (Test-Excluded $rel) { $skipped += $rel; continue }
        $to = Join-Path $dir $rel
        New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
        Copy-Item $f.FullName $to; $n++
    }
    # ZRGMonitor: ZRGMonitor.* と、ZRGAgent にない dll など（同じ名前で中身が違えば止まる。平らに並べるため）
    $src = Join-Path $Build 'ZRGMonitor'
    foreach ($f in Get-ChildItem $src -Recurse -File) {
        $rel = $f.FullName.Substring($src.Length + 1)
        if (Test-Excluded $rel) { $skipped += "ZRGMonitor\$rel"; continue }
        $to = Join-Path $dir $rel
        if (Test-Path $to) {
            if ((Get-FileHash $to).Hash -ne (Get-FileHash $f.FullName).Hash) { Fail "ZRGAgent と ZRGMonitor で、同じ名前で中身の違うファイルがあります: $rel（パッケージの版をそろえる）" }
            continue
        }
        New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
        Copy-Item $f.FullName $to; $n++
    }
    foreach ($k in $ExtraFiles.Keys) {
        $s = Join-Path $Repo $ExtraFiles[$k]
        if (-not (Test-Path $s)) { Fail "ファイルがありません: $s" }
        $to = Join-Path $dir $k
        New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
        Copy-Item $s $to -Force; $n++
    }
    foreach ($k in $ReadMes.Keys) {
        $s = Join-Path $Repo $ReadMes[$k]
        if (Test-Path $s) { Copy-Item $s (Join-Path $dir $k) -Force; $n++ }
        else { Write-Host "ReadMe がありません（Publish の確認で止まる）: $s" -ForegroundColor Yellow }
    }
    Say "配布フォルダー: $dir（$n 個、版 $($p.Version)）"
    if ($skipped) { Say ('入れなかったもの: ' + ($skipped -join ', ')) }

    # 入っていたら止まる（署名の前に。秘密が入っていたら、署名する PC に持っていく前に止める）
    $r = Test-Contents $dir
    if ($r.NG.Count) { $r.NG | ForEach-Object { Write-Host "  NG $_" -ForegroundColor Red }; Fail '配布フォルダーに問題があります' }

    # 署名を別の PC で行うためのバッチ（配布フォルダーの外に置く）
    $files = ($SignTargets | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $cmd = @('@echo off', 'rem ZRG のコード署名。USB トークンを挿して、管理者として実行する（トークンのパスワードを聞かれる）',
        ('cd /d "%~dp0' + $p.Name + '"'), 'set ST=signtool',
        'rem Windows SDK の signtool（いちばん新しい版の x64）。なければ PATH の signtool',
        'for /f "delims=" %%i in (''dir /b /s "C:\Program Files (x86)\Windows Kits\10\bin\signtool.exe" 2^>nul ^| findstr /i "x64"'') do set "ST=%%i"',
        ('"%ST%" sign /a /n "' + $SignerName + '" /fd SHA256 /tr ' + $TimeStampUrl + ' /td SHA256 ' + $files),
        ('"%ST%" verify /pa ' + $files),
        'pause')
    [IO.File]::WriteAllLines((Join-Path $OutRoot 'sign_here.cmd'), $cmd, [Text.Encoding]::GetEncoding(932))
}

# ---- コード署名 ---------------------------------------------------------------------------------
function Invoke-Sign {
    $p = Get-PackageName
    $dir = Join-Path $OutRoot $p.Name
    $todo = @($SignTargets | Where-Object { -not (Test-Signed (Join-Path $dir $_)) })
    if ($todo.Count -eq 0) { Say '署名済みです'; return }
    $st = Find-SignTool
    if (-not $st) { Fail 'signtool が見つかりません。署名できる PC で sign_here.cmd を実行するか、-SignTool で場所を指定してください' }
    Say ('署名します（トークンのパスワードを聞かれたら入力）: ' + ($todo -join ', '))
    Push-Location $dir
    try {
        & $st sign /a /n $SignerName /fd SHA256 /tr $TimeStampUrl /td SHA256 $todo
        if ($LASTEXITCODE -ne 0) { Fail '署名に失敗しました（トークンが挿さっているか、証明書が見えるか確認）' }
    }
    finally { Pop-Location }
}

# ---- 確認 ---------------------------------------------------------------------------------------
function Test-Package {
    $p = Get-PackageName
    $dir = Join-Path $OutRoot $p.Name
    if (-not (Test-Path $dir)) { Fail "配布フォルダーがありません: $dir" }
    $r = Test-Contents $dir
    $ng = @($r.NG)
    $actual = $r.Files
    foreach ($k in $ReadMes.Keys) { if ($actual -notcontains $k) { $ng += "ファイルがない: $k（$($ReadMes[$k])）" } }
    # 署名
    foreach ($k in $SignTargets) { if (-not (Test-Signed (Join-Path $dir $k))) { $ng += "署名がない・無効: $k" } }
    # バージョンが揃っている
    $main = (Get-Item (Join-Path $dir 'ZRGAgent.dll')).VersionInfo.FileVersion
    foreach ($k in $VersionTargets) {
        $v = (Get-Item (Join-Path $dir $k)).VersionInfo.FileVersion
        if ($v -ne $main) { $ng += "バージョンが違う: $k $v（本体 $main）" }
    }
    # いまのコミットから作ったか（ProductVersion の +<コミット>。タグを付けるコミットと同じであること）
    $head = (git -C $Repo rev-parse HEAD).Trim()
    if ($p.Product -notmatch '\+([0-9a-f]{7,40})') { $ng += "ProductVersion にコミットがない: $($p.Product)" }
    elseif (-not $head.StartsWith($Matches[1]) -and -not $Matches[1].StartsWith($head)) { $ng += "いまのコミット（$($head.Substring(0, 7))）と違うコミット（$($Matches[1])）から作ったもの。-Step Package からやり直す" }
    # ReadMe に今回のバージョンが書いてある
    foreach ($k in $ReadMes.Keys) {
        $f = Join-Path $dir $k
        if ((Test-Path $f) -and -not (Select-String -Path $f -SimpleMatch $p.Version -Quiet)) { $ng += "$k に $($p.Version) の記載がない" }
    }
    # CHANGELOG.md の「まだ出していない変更」を「## <版> - <日付>」にしたか
    $cl = Join-Path $Repo 'CHANGELOG.md'
    if (-not (Select-String -Path $cl -Pattern ('^## ' + [regex]::Escape($p.Version) + '( |$)') -Quiet -Encoding UTF8)) { $ng += "CHANGELOG.md に「## $($p.Version) - <日付>」の見出しがない" }
    if ($ng.Count) { $ng | ForEach-Object { Write-Host "  NG $_" -ForegroundColor Red }; Fail '配布フォルダーに問題があります' }
    Say "確認 OK（ファイル $($actual.Count) 個、署名 $($SignTargets.Count) 個、バージョン $main）"
    Show-DiffFromPrevious $actual
}

# ---- 前の版との違い（増えた・減ったファイルを人が確認する。NuGet の更新で知らない dll が増えることがあるため） ----
function Show-DiffFromPrevious($actual) {
    $page = $env:ZRG_DOWNLOAD_PAGE      # ダウンロードのページの HTML のファイル（任意）
    if (-not $page -or -not (Test-Path $page)) { Write-Host "前の版と比べません（ZRG_DOWNLOAD_PAGE がない、またはファイルがない）" -ForegroundColor Yellow; return }
    $m = [regex]::Match([IO.File]::ReadAllText($page), 'files/(zrg_[0-9_]+)\.zip')
    if (-not $m.Success) { return }
    $prev = $m.Groups[1].Value
    if ($prev -eq (Get-PackageName).Name) { return }
    $tmp = Join-Path $env:TEMP "$prev.zip"
    curl.exe -s -o $tmp ($WebDir + "$prev.zip")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { Write-Host "前の版（$prev）を取得できませんでした" -ForegroundColor Yellow; return }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($tmp)
    $old = @($z.Entries | Where-Object { $_.Name } | ForEach-Object { ($_.FullName -replace '^[^/]+/', '') -replace '/', '\' })
    $z.Dispose(); Remove-Item $tmp
    $added = @($actual | Where-Object { $old -notcontains $_ })
    $removed = @($old | Where-Object { $actual -notcontains $_ })
    if (-not $added -and -not $removed) { Say "前の版（$prev）とファイルの構成は同じです"; return }
    Write-Host "前の版（$prev）との違い（意図したものか確認する）:" -ForegroundColor Yellow
    $added | ForEach-Object { Write-Host "  + $_" -ForegroundColor Yellow }
    $removed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
}

# ---- zip ・ サーバーに置く ------------------------------------------------------------------------
function Invoke-Publish {
    Test-Package
    $p = Get-PackageName
    $dir = Join-Path $OutRoot $p.Name
    $zip = Join-Path $OutRoot ($p.Name + '.zip')
    if (Test-Path $zip) { Remove-Item $zip }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # zip の中は「zrg_x_x_x\ファイル」
    [IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
    Say "zip: $zip（$((Get-Item $zip).Length) バイト、SHA256 $hash）"
    if ($NoUpload) { return }
    if (-not $WebDir) { Say 'ZRG_UPLOAD_URL がないので、サーバーには置きません（zip まで）'; return }

    $url = $WebDir + $p.Name + '.zip'
    $code = curl.exe -s -o NUL -w '%{http_code}' $url
    if ($code -eq '200' -and -not $Force) { Fail "サーバーに同じ名前の zip があります（バージョンを上げ忘れていないか。上書きするなら -Force）: $url" }
    if ($SshKey -and (Test-Path $SshKey) -and $SshHost -and $SshUser -and -not $Ftp) {
        Say "サーバーに置きます（SSH の鍵）: $url"
        $remote = $SshDir + $p.Name + '.zip'
        scp -P $SshPort -i $SshKey -o BatchMode=yes $zip "${SshUser}@${SshHost}:${remote}"
        if ($LASTEXITCODE -ne 0) { Fail "アップロードに失敗しました（scp $LASTEXITCODE）。鍵: $SshKey" }
        # scp は umask に従うので、Web から読めるようにする（ほかの zip と同じ 604）
        ssh -p $SshPort -i $SshKey -o BatchMode=yes "${SshUser}@${SshHost}" "chmod 604 $remote"
        if ($LASTEXITCODE -ne 0) { Fail "パーミッションを変えられませんでした（ssh $LASTEXITCODE）" }
    } else {
        if (-not $FtpDir) { Fail 'SSH の設定（ZRG_UPLOAD_SSH_*）も FTP の設定（ZRG_UPLOAD_FTP_DIR）もありません' }
        $cred = $env:ZRG_FTP_USER
        if (-not $cred) {
            $u = Read-Host 'FTP ユーザー'
            $s = Read-Host 'FTP パスワード' -AsSecureString
            $cred = $u + ':' + [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
        }
        Say "サーバーに置きます（FTP）: $url"
        curl.exe -s --max-time 600 --ssl-reqd --user $cred -T $zip ($FtpDir + $p.Name + '.zip')
        if ($LASTEXITCODE -ne 0) { Fail "アップロードに失敗しました（curl $LASTEXITCODE）" }
    }
    # 置いたものをダウンロードし直して同じか確かめる
    $back = Join-Path $env:TEMP ($p.Name + '_check.zip')
    curl.exe -s -o $back ($url + '?x=' + (Get-Random))
    $hash2 = (Get-FileHash $back -Algorithm SHA256).Hash
    Remove-Item $back
    if ($hash2 -ne $hash) { Fail 'サーバーの zip が手元と一致しません（キャッシュの可能性。少し待ってもう一度確認）' }
    Say "公開しました: $url"
    Save-ToArchive $zip 'ZRG'
    Write-DownloadHash ($p.Name + '.zip') $hash
    New-ReleaseTag $p.Version
    Say 'このあと: ダウンロードのページ（最新版の行・SHA-256）と更新履歴を直す'
}

# ---- ダウンロードのページに SHA-256 を書く----
#   download.html に <code data-file="zip の名前">…</code> があれば、その中身を今回の SHA-256 にする。
#   なければ、最新版の行に入れる 1 行を表示する（ページを直すときに貼る）。
function Write-DownloadHash([string]$zipName, [string]$hash) {
    $page = $env:ZRG_DOWNLOAD_PAGE
    if (-not $page -or -not (Test-Path $page)) {
        Write-Warning "ありません: $page（ZRG のダウンロードのページを作るときに、最新版の行に次の 1 行を入れる）"
        Write-Host ('  <br><span class="sha">SHA-256: <code data-file="' + $zipName + '">' + $hash + '</code></span>')
        return
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    $html = [IO.File]::ReadAllText($page, $enc)
    $pat = '(<code[^>]*data-file="' + [regex]::Escape($zipName) + '"[^>]*>)[^<]*(</code>)'
    if ([regex]::IsMatch($html, $pat)) {
        $html = [regex]::Replace($html, $pat, '${1}' + $hash + '${2}')
        [IO.File]::WriteAllText($page, $html, $enc)
        Say "download.html に SHA-256 を書きました（$zipName）"
    } else {
        Write-Host 'download.html の最新版の行（1 つ目のセルの説明のあと）に入れてください:' -ForegroundColor Yellow
        Write-Host ('  <br><span class="sha">SHA-256: <code data-file="' + $zipName + '">' + $hash + '</code></span>')
    }
}

# ---- 公開した zip を、保存用の git のリポジトリ（任意。ZRG_RELEASES_REPO）に残す（サーバーから消えても困らないように）----
#   保存用のリポジトリは製品のリポジトリと同じフォルダーに clone する（tools\save-release.ps1 を持つもの）。
#   失敗しても公開は終わっているので止めない（あとで tools\save-release.ps1 を手で実行）。
function Save-ToArchive([string]$zipPath, [string]$product) {
    if (-not $env:ZRG_RELEASES_REPO) { Say '保存用のリポジトリ（ZRG_RELEASES_REPO）がないので、保存しません'; return }
    $arc = Join-Path (Split-Path $Repo -Parent) 'Releases'
    if (-not (Test-Path (Join-Path $arc '.git'))) {
        Say "保存用のリポジトリを clone します: $arc"
        git clone -q $env:ZRG_RELEASES_REPO $arc
    }
    $tool = Join-Path $arc 'tools\save-release.ps1'
    if (Test-Path $tool) { & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -Zip $zipPath -Product $product }
    if (-not (Test-Path $tool) -or $LASTEXITCODE -ne 0) { Write-Host ('Releases に保存できませんでした。あとで: powershell -File "' + $tool + '" -Zip "' + $zipPath + '" -Product ' + $product) -ForegroundColor Yellow }
}

# ---- タグ: 公開したときのコミットにタグ vX.Y.Z を付けて push する -----------------------------------
function New-ReleaseTag($version) {
    $tag = 'v' + $version
    if (git -C $Repo tag -l $tag) { Write-Host "タグ $tag はもうあります（付け直すなら git tag -d $tag と git push origin :refs/tags/$tag のあと再実行）" -ForegroundColor Yellow; return }
    $dirty = git -C $Repo status --porcelain --untracked-files=no
    if ($dirty) { Write-Host 'コミットしていない変更があります。タグはコミット済みの内容に付きます:' -ForegroundColor Yellow; $dirty | ForEach-Object { Write-Host "  $_" } }
    git -C $Repo tag -a $tag -m ("ver $version（" + (Get-Date).ToString('yyyy-MM-dd') + ' 公開）')
    if ($LASTEXITCODE -ne 0) { Fail "タグ $tag を付けられませんでした" }
    git -C $Repo push -q origin $tag
    if ($LASTEXITCODE -ne 0) { Fail "タグ $tag を push できませんでした（あとで git push origin $tag）" }
    Say "タグ $tag を付けました（$((git -C $Repo rev-parse --short HEAD).Trim())）"
}

if (-not (Test-Path $OutRoot)) { New-Item -ItemType Directory -Force $OutRoot | Out-Null }
# 8.3 の短い名前（ADMINI~1 など）を長い名前にする（Get-ChildItem の FullName は長い名前なので、相対パスを切り出すときにずれないように）
$OutRoot = (Get-Item -LiteralPath $OutRoot).FullName.TrimEnd('\')
switch ($Step) {
    'Package' { Invoke-Package; Say ("次: 署名（" + (Join-Path $OutRoot 'sign_here.cmd') + '）→ .\release.ps1 -Step Publish') }
    'Sign' { Invoke-Sign; Test-Package }
    'Publish' { Invoke-Publish }
    'All' { Invoke-Package; Invoke-Sign; Invoke-Publish }
}
