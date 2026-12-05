# 配布の zip の作り方（Release）

`release.ps1` で、ビルド（`dotnet publish`）→ 配布フォルダー → コード署名 → 確認 → zip → （設定があれば）サーバーに置く → タグ、を行います。Windows PowerShell 5.1 で動かします。

## 使い方

```powershell
.\release.ps1                     # すべて続けて（署名できる PC で）
.\release.ps1 -NoUpload           # zip まで（サーバーには置かない）
.\release.ps1 -Step Package -OutRoot $env:TEMP\zrg-release   # 試しに配布フォルダーだけ作る
# 署名を別の PC（コード署名の証明書のある PC）で行うとき
.\release.ps1 -Step Package       # 未署名の配布フォルダーと sign_here.cmd を作る
#   → 配布フォルダーを署名する PC にコピーし、sign_here.cmd を管理者で実行して、戻す
.\release.ps1 -Step Publish       # 確認 → zip → サーバー
```

- 版の番号は `Directory.Build.props` の `<Version>` で決めます（ZRGAgent・ZRGMonitor が同じ版になる）。配布の名前は `zrg_x_x_x`、タグは `vX.Y.Z` です。版を上げる・ReadMe と CHANGELOG.md に書くのは、先に済ませておきます（スクリプトは版を上げません）。
- 配布フォルダーは `-OutRoot`（既定 `C:\work\release`）の下の `zrg_x_x_x`、zip は `zrg_x_x_x.zip` です。

## サーバーに置くときの設定（環境変数）

置き先は、スクリプトに書かずに環境変数で渡します。`ZRG_UPLOAD_URL` がないときは、zip まで作って止まります。

| 環境変数 | 中身 |
|---|---|
| `ZRG_UPLOAD_URL` | 公開する URL のフォルダー（例 `https://example.com/files/`）。置いたあと、ここから落として SHA-256 を確かめる |
| `ZRG_UPLOAD_SSH_HOST`・`ZRG_UPLOAD_SSH_PORT`（既定 22）・`ZRG_UPLOAD_SSH_USER`・`ZRG_UPLOAD_SSH_DIR`・`ZRG_UPLOAD_SSH_KEY` | SSH（scp）で置くとき。鍵はファイルのパス（例 `~/.ssh/zrg_upload`） |
| `ZRG_UPLOAD_FTP_DIR`・`ZRG_FTP_USER` | SSH を使わない（または `-Ftp`）ときの FTP。`ZRG_FTP_USER` は `ユーザー:パスワード`（ないときは実行時に聞く） |
| `ZRG_RELEASES_REPO` | 公開した zip を保存する git のリポジトリ（任意） |
| `ZRG_DOWNLOAD_PAGE` | ダウンロードのページの HTML（任意。前の版と比べる・SHA-256 を書きこむ） |

鍵・パスワードの値は、リポジトリにもチャットにも書かないでください。

## 配布するもの

ZRGAgent の publish の出力（Microsoft.Extensions.* などの dll を含む）と ZRGMonitor の出力に、`appsettings.json`（ひな形）・`tools\`（install・uninstall・set-token）・`LICENSE`・`NOTICE`・`ReadMe_ja.txt`・`ReadMe_en.txt` を加えます。.NET 10 のランタイムは入れません（framework-dependent）。

確認で止まるもの:

- 必ず要るファイルがない（ZRGAgent・ZRGMonitor の exe・dll・runtimeconfig.json・deps.json、`appsettings.json`、`tools\` の 3 つ、`LICENSE`・`NOTICE`、ReadMe）
- `appsettings.json` の `ExmentApiToken`・`ExmentApiTokenProtected`・`ExmentApiUrl` が空でない、配るテキストにトークンの値がある
- 入れてはいけないもの（`appsettings.*.json`・`secrets.json`・`*.pfx`・`*.cer`・`*.key`・`*.p12`・`*.snk`・記録・ログ・`whitelist.txt`・`zrg-firewall-state.json`・`*.pdb` など）がある
- 自分の dll 以外の dll に Microsoft の署名がない（知らない dll が増えたときに気づくため）

## コード署名

`ZRGAgent.exe`・`ZRGAgent.dll`・`ZRGMonitor.exe`・`ZRGMonitor.dll` に署名します（`signtool sign /a /n "<署名者>" /fd SHA256 /tr <タイムスタンプ> /td SHA256`）。証明書はリポジトリに入れません（USB のトークンなど、署名する PC にあるもの）。署名者の名前は `release.ps1` の `$SignerName` です。フォークして配るときは、自分の証明書の名前に変えてください。

## 公開の前の確認（手で）

試しの仮想マシンで、次を確かめます。

- zip を展開し、管理者の PowerShell で `tools\install.ps1` を実行すると、`C:\ZRG` に置かれ、サービス `ZRGAgent` が動く
- `ZRGAgent.exe` の版が今回の番号で、デジタル署名がある
- `tools\set-token.ps1` でトークンを書け、Exment 連携で承認を読める（Exment 連携を試すとき）
- `tools\uninstall.ps1` で消え、Windows の「リモート デスクトップ」の規則が戻る
