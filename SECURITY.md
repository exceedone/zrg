# セキュリティの方針（下書き）

ZRG は RDP の入口を開け閉めし、接続の中を記録するソフトウェアです。脆弱性を見つけたときは、次のとおり知らせてください。

## 報告のしかた

- **公開の Issue・Pull Request・掲示板には書かないでください。**
- GitHub のリポジトリ [exceedone/zrg](https://github.com/exceedone/zrg) の「Security」タブの **Report a vulnerability**（Private vulnerability reporting。https://github.com/exceedone/zrg/security/advisories/new ）から報告してください。
- 使えないときは、株式会社エクシード・ワンの問い合わせ窓口（https://exceedone.co.jp/）に、件名に「ZRG の脆弱性」と書いて連絡してください。
- 書いてほしいこと: 影響のある版（またはコミット）、再現の手順、想定される影響（例: 承認なしで RDP のポートが開く、記録が改ざんできる、秘密が読める）、回避策があれば。

## 受けたあとの流れ（目安）

| 段 | 目安 |
|---|---|
| 受け取りの返事 | 5 営業日以内 |
| 影響の判断と、直す予定の連絡 | 10 営業日以内 |
| 直した版の公開 | 影響の大きさによる。公開と同時に、報告した方の了解のうえで GitHub Security Advisory を出す |

報告していただいた方のお名前は、ご希望があれば Advisory に載せます。

## 対象にするもの

- `ZRGAgent`・`ZRGMonitor`・`ZRGVault` と、`tools/` のスクリプト
- `exment-plugin/`（Exment のプラグイン）
- 配布の zip（コード署名を含む）

Exment 本体・Windows・.NET の脆弱性は、それぞれの提供元に報告してください。

## サポートする版

ベータの間は、**最新の版だけ**を直します。正式版を出したあとの方針は、ここに追記します。

## 使う方へのお願い

- 置いた先の `C:\ZRG` は、管理者と SYSTEM だけが読めるようにしてください（Exment の API のトークンは DPAPI〈LocalMachine〉で守っていますが、その PC で読める人は戻せます）。
- 記録（画面・キー入力）には機密が入ることがあります。記録のフォルダーの権限と保存期間を決めてから使ってください。
- 配布の zip のコード署名（`Exceedone Co., Ltd.`）を確かめてから使ってください。
