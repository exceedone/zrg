# ZRG（Zero-trust RDP Guard）

[English](README.en.md)

> **ベータ版です。** 動きや設定の名前は、正式版までに変わることがあります。本番の環境で使う前に、試しの環境で確かめてください。ライセンスのとおり、無保証で提供します。

ZRG は、Windows の PC・サーバーへの RDP（リモート デスクトップ）の接続を、**許可した相手・許可した時間だけ**に絞り、接続の中で起きたことを記録する、オープンソースの Windows のエージェントです。

- **RDP のポートを閉じておき、承認された IP だけを開ける**（Windows Firewall）。承認は、許可する IP の一覧のファイル（スタンドアロン）か、[Exment](https://exment.net/) のワークフロー（Exment 連携）で出します。
- **期限が来たら閉じる**。接続の時間・時間帯の制限、開始期限（「いまつなぐ」）もあります。
- **許可していない接続を知らせる・切る**（検知モード／遮断モード）。RD ゲートウェイ経由の接続も見分けます。
- **ログオンの直後の確認**（認証アプリの 6 桁。TOTP の秘密は Exment の側にあり、PC には置きません）。
- **接続の中を記録する**: 画面（変化したときだけ）・キー入力（パスワードの欄は文字数だけ）・クリップボード・ファイルのコピー。記録は改ざんを見つけられる形（ハッシュの鎖）で残します。
- **ZRG Vault**（作っている途中）: 接続に使う資格情報を、PC ごとの鍵で暗号化して預ける仕組み。

## 記録する前に、必ず告知してください

ZRG は、RDP のセッションの**画面・キー入力・クリップボード・ファイルのコピー**を記録できます。従業員や外部の作業者の PC で使うときは、**使う前に、記録すること・記録する内容・目的・保存期間・見る人を、記録される人に告知してください。** 就業規則や社内の規程に書く、同意を得るなど、国や地域の法令（個人情報・労働・通信の秘密に関するもの）に従った手続きが要ることがあります。

ZRG は、セッションが始まるたびに、記録していることを知らせるウィンドウをその人の画面に出します（出せないときは記録しません）。それでも、事前の告知と規程の整備は、使う会社の責任です。

## 中身

| フォルダー | 中身 | ライセンス |
|---|---|---|
| `ZRGAgent/` | Windows サービス。RDP のセッションの監視、Windows Firewall の開け閉め、承認の反映、記録の受け取りと保存、Exment への送信 | Apache-2.0 |
| `ZRGMonitor/` | セッションの中で動く記録の exe（画面・キー入力・クリップボード・ファイルのコピー、記録の通知、ログオンの確認のウィンドウ） | Apache-2.0 |
| `ZRGVault/` | ZRG Vault の暗号の部品（作っている途中） | Apache-2.0 |
| `ZRG.Tests/` | テスト（xUnit） | Apache-2.0 |
| `exment-plugin/` | Exment のプラグイン（記録の保存・承認・ログオンの確認・「いまつなぐ」の画面） | **GPL-3.0** |
| `tools/` | 置く・消す・Exment の API のトークンを守って書く PowerShell | Apache-2.0 |
| `Release/` | 配布の zip を作るスクリプト | Apache-2.0 |
| `docs/reference.md` | 各機能の動き・設定の詳しい説明 | Apache-2.0 |

## 動く環境

- 64 ビット版の Windows（x64。RDP を受ける側）
- ソースから入れるとき: **.NET 10 SDK**（`tools\install.ps1` がビルドします）。動くときは .NET 10 Runtime と Windows Desktop Runtime を使います（SDK に入っています）
- 入れる・消す・設定するには、管理者の権限
- Exment 連携のとき: Exment に `exment-plugin` のプラグインを入れる

## ビルドとテスト

```powershell
dotnet build ZRG.slnx -c Release
dotnet test ZRG.slnx
# Exment のプラグイン（PHP 8.2 以降）
php exment-plugin/tests/ConnectNowTest.php
php exment-plugin/tests/GatewayIngestTest.php
php exment-plugin/tests/LogonTotpTest.php
```

- .NET 10 SDK が要ります（`net10.0-windows`、`win-x64`）。ソリューションは `ZRG.slnx`（新しい形式）です。
- テストは、本物の Firewall・レジストリ・イベントログ・セッションには触りません。テストの中の IP は文書用のアドレス（`192.0.2.0/24` など）、アカウントは架空の `CONTOSO\taro` などです。

## 置き方（試し）

1. [Releases](https://github.com/exceedone/zrg/releases) から最新の版のソース コードを取って展開します（リポジトリを clone してもかまいません）。
2. 展開したフォルダーで、**管理者の PowerShell** を開いて実行します。

   ```powershell
   Get-ChildItem -Recurse | Unblock-File                              # zip を取ったときだけ
   powershell -ExecutionPolicy Bypass -File .\tools\install.ps1       # ビルドして C:\ZRG に置き、サービス ZRGAgent を登録する
   powershell -ExecutionPolicy Bypass -File .\tools\set-token.ps1     # Exment 連携のときだけ: API のトークンを DPAPI で守って C:\ZRG\appsettings.json に書く
   ```

   置き場所は `install.ps1` の `-InstallDir` で変えられます。もうある `appsettings.json` は上書きしません。
3. 設定は `C:\ZRG\appsettings.json` の `ZRG` です。はじめは検知モード（`Mode: Detect`。既定）で試し、思ったとおりに動くのを確かめてから遮断モードにしてください。`C:\ZRG` は管理者と SYSTEM だけが読めるようにしてください。各設定の意味は [docs/reference.md](docs/reference.md) にあります。
4. 消すとき: `powershell -ExecutionPolicy Bypass -File .\tools\uninstall.ps1`（Windows の RDP の Firewall の規則も元に戻します）。

既定の設定では、何も止めず、何も記録しません（`Mode=Detect`・`AutoBlockOnStart=false`・`EnableMonitor=false`・`LogonVerification=Off`）。

## 決まり

- トークン・パスワード・鍵の値は、リポジトリの `appsettings.json` に書かないでください（空のままにする）。置いた先で `tools\set-token.ps1` を使います。
- 協力のしかた（ライセンスの分け方・DCO の Signed-off-by）は [CONTRIBUTING.md](CONTRIBUTING.md) を見てください。不具合・要望は [Issues](https://github.com/exceedone/zrg/issues) に書いてください。脆弱性の報告のしかたは [SECURITY.md](SECURITY.md) を見てください（公開の Issue には書かないでください）。

## サポート

このソフトウェアは無償・無保証です。導入の支援、有償のサポート、Exment の管理画面のサービス（SaaS）は、株式会社エクシード・ワンが提供しています（https://exceedone.co.jp/）。

## ライセンス

- ZRG の本体（`exment-plugin/` のほか全部）: [Apache License 2.0](LICENSE)
- `exment-plugin/`: [GNU General Public License v3.0](exment-plugin/LICENSE)（Exment〈GPL-3.0〉の中で動くため）
- 一緒に配る第三者のソフトウェア: [NOTICE](NOTICE)

Copyright 2026 Exceedone Co., Ltd.
