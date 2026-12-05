# 署名つきの zip を GitHub の Releases に添える手順 / Adding a signed zip to a GitHub release

v0.9.0 はソースだけで出しました。コードの署名の鍵（USB のトークン）がある日に、この手順で署名つきの zip を作り、同じリリースに添えます。

スクリプトは [Release/release.ps1](../Release/release.ps1)、くわしい説明は [Release/README.md](../Release/README.md) にあります。

## 0. 前に確かめること

- 署名する PC に、`Exceedone Co., Ltd.` のコード署名の証明書（USB のトークン）と Windows SDK の `signtool` がある。
- ビルドする PC に、.NET 10 SDK と Git があり、`gh`（GitHub CLI）でリポジトリに書ける。
- 添える版のタグ（例 `v0.9.0`）を取り出しておく。`Directory.Build.props` の `<Version>` が、その版と同じであること。

```powershell
git fetch --tags
git switch --detach v0.9.0
```

## 1. 未署名の配布フォルダーを作る（ビルドする PC）

`-OutRoot` で、ほかの版の配布物と分けた作業用のフォルダーを使います。

```powershell
.\Release\release.ps1 -Step Package -OutRoot C:\work\zrg-pkg
```

`C:\work\zrg-pkg\zrg_0_9_0\`（配布フォルダー）と `sign_here.cmd` ができます。

## 2. 署名する（署名する PC）

1. `zrg_0_9_0\` と `sign_here.cmd` を、署名する PC にコピーします。
2. `sign_here.cmd` を管理者で実行します。トークンの PIN は、その場で人が入れます（スクリプトやファイルに書かない）。
3. 署名の対象は `ZRGAgent.exe`・`ZRGAgent.dll`・`ZRGMonitor.exe`・`ZRGMonitor.dll` です。タイムスタンプは `http://timestamp.sectigo.com`（SHA-256）です。
4. 署名したフォルダーを、ビルドする PC の `C:\work\zrg-pkg\` に戻します。

## 3. 確かめて zip にする（ビルドする PC）

```powershell
.\Release\release.ps1 -Step Publish -OutRoot C:\work\zrg-pkg -NoUpload
```

スクリプトが確かめること:
- 4 つのファイルの署名が有効で、署名者が `Exceedone Co., Ltd.`、タイムスタンプがあること
- そのほかの dll に Microsoft の署名があること
- 要るファイルがそろっていること

確かめが通ると、`C:\work\zrg-pkg\zrg_0_9_0.zip` と SHA-256 を出します。`-NoUpload` なので、会社のサーバーには置かず、タグも付けません（タグはもうあります）。

自分の目でも確かめます:

```powershell
Get-AuthenticodeSignature C:\work\zrg-pkg\zrg_0_9_0\ZRG*.exe, C:\work\zrg-pkg\zrg_0_9_0\ZRG*.dll | Format-Table Status, SignerCertificate -AutoSize
Get-FileHash C:\work\zrg-pkg\zrg_0_9_0.zip -Algorithm SHA256
```

## 4. リリースに添える

```powershell
gh release upload v0.9.0 C:\work\zrg-pkg\zrg_0_9_0.zip -R exceedone/zrg
```

そのあと、リリースの本文（英語と日本語）を直します。
- 「This release is source only / この版はソースだけです」の行を消す。
- 入れ方に、zip から入れる手順を足す。zip の中の `tools\install.ps1` はビルドせずに置くので、.NET 10 SDK は要らず、**.NET 10 Runtime と .NET 10 Desktop Runtime** があれば動きます。手順は、展開 → `Get-ChildItem -Recurse | Unblock-File` → 管理者で `tools\install.ps1` です。
- zip の SHA-256 を書く。

```powershell
gh release edit v0.9.0 -R exceedone/zrg --notes-file <直した本文のファイル>
```

## 5. あとで確かめること

- リリースのページから zip を落とし、SHA-256 が本文と同じこと。
- 試しの PC（Windows の x64、.NET 10 Runtime と Desktop Runtime だけを入れたもの）で、zip から入れて `ZRGAgent` が動くこと。そのあと消すこと。

---

## English summary

v0.9.0 was released as source only. When the code-signing token is available:

1. Check out the release tag (`git switch --detach v0.9.0`) and confirm that `<Version>` in `Directory.Build.props` matches.
2. Build PC: `.\Release\release.ps1 -Step Package -OutRoot C:\work\zrg-pkg`. This creates the unsigned folder `zrg_0_9_0\` and `sign_here.cmd`.
3. Signing PC: copy both over and run `sign_here.cmd` as administrator. A person enters the token PIN there; never store it anywhere. It signs `ZRGAgent.exe/.dll` and `ZRGMonitor.exe/.dll` with a SHA-256 timestamp. Copy the signed folder back.
4. Build PC: `.\Release\release.ps1 -Step Publish -OutRoot C:\work\zrg-pkg -NoUpload`. This verifies the signatures (signer `Exceedone Co., Ltd.`, timestamp, Microsoft-signed dependencies) and writes `zrg_0_9_0.zip` and its SHA-256. Nothing is uploaded and no tag is created.
5. Run `gh release upload v0.9.0 C:\work\zrg-pkg\zrg_0_9_0.zip -R exceedone/zrg`. Then edit the release notes: remove the "source only" line, add the zip install steps (the zip's `tools\install.ps1` does not build, so only the .NET 10 Runtime and Desktop Runtime are needed) and add the SHA-256.
6. Download the zip from the release page, check the SHA-256, and test an install on a clean x64 machine.
