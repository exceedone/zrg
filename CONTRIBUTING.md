# ZRG への協力のしかた / Contributing to ZRG

ZRG（Zero-trust RDP Guard）に関心を持っていただき、ありがとうございます。不具合の報告・要望・Pull Request を歓迎します。
Thank you for your interest in ZRG. Bug reports, feature requests and pull requests are welcome. (English summary below.)

## ライセンスの分け方

ZRG は 2 つのライセンスに分かれています。

| 場所 | ライセンス | 理由 |
|---|---|---|
| `exment-plugin/` の下 | GNU GPL v3.0（[exment-plugin/LICENSE](exment-plugin/LICENSE)） | Exment（GPL-3.0）の中で動くプラグインのため |
| それ以外（ZRGAgent・ZRGMonitor・ZRGVault・テスト・tools・Release・docs） | Apache License 2.0（[LICENSE](LICENSE)） | |

Pull Request で送っていただいた変更は、変更した場所のライセンスで出すことに同意いただいたものとします。1 つの変更で両方の場所を変えるときは、それぞれのライセンスになります。`exment-plugin/` のコードを、Apache-2.0 の側（ZRGAgent など）に写さないでください（逆も同じ）。

## DCO（Developer Certificate of Origin）

ZRG は CLA（著作権の譲渡の契約）を求めません。代わりに、[DCO 1.1](https://developercertificate.org/) に同意していただきます。コミットのメッセージの最後に、次の 1 行を付けてください（`git commit -s` で付きます）。

```
Signed-off-by: Taro Yamada <taro@example.com>
```

名前とアドレスは、本当のもの（連絡がつくもの）にしてください。Signed-off-by のないコミットは、マージの前に付け直していただきます。

## 送る前に

- 大きな変更は、先に Issue で相談してください（動きや設定の名前が変わるものなど）。
- ビルドとテストを通してください。

  ```powershell
  dotnet build ZRG.slnx -c Release   # 警告 0
  dotnet test ZRG.slnx
  php exment-plugin/tests/ConnectNowTest.php    # exment-plugin を変えたとき（tests の下のすべて）
  ```

  Pull Request では、GitHub Actions（`.github/workflows/ci.yml`）が同じことを確かめます。
- テストは、本物の Firewall・レジストリ・イベントログ・セッションに触らない形にしてください（今のテストと同じく、差しかえの部品を使う）。テストの IP は文書用のアドレス（`192.0.2.0/24`・`198.51.100.0/24`・`2001:db8::/32`）、アカウントは架空の名前（`CONTOSO\taro` など）にしてください。
- トークン・パスワード・鍵・本物のユーザー名や IP を、コード・テスト・Issue・ログに書かないでください。
- 文字コードは UTF-8、改行は CRLF（`.editorconfig` のとおり）。PowerShell のスクリプトは BOM 付きにします。

## 脆弱性

脆弱性は公開の Issue に書かず、[SECURITY.md](SECURITY.md) のとおりに報告してください。

## 行動の決まり

相手を尊重して、建設的に話してください。嫌がらせや差別的な発言は、Issue・Pull Request から削除し、くり返すときは参加をお断りすることがあります。

---

## English summary

- **Licenses**: everything under `exment-plugin/` is GPL-3.0 (the plugins run inside Exment, which is GPL-3.0); everything else is Apache-2.0. Contributions are licensed under the license of the directory they change. Do not copy code between the two parts.
- **DCO, no CLA**: sign off every commit with `git commit -s` (`Signed-off-by: Your Name <you@example.com>`), certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Use your real name and a reachable address.
- **Before you send a PR**: open an issue first for large changes; make `dotnet build ZRG.slnx -c Release` (0 warnings), `dotnet test ZRG.slnx` and the PHP tests pass (CI runs them too); keep tests away from the real firewall, registry, event log and sessions; use documentation IP ranges and fictional accounts in tests; never commit tokens, passwords, keys or real names.
- **Security issues**: do not open public issues; follow [SECURITY.md](SECURITY.md).
- **Be respectful.**
