# ExmentZRG（Exment のプラグイン）

ZRG のサービス（ZRGAgent）が送る記録を Exment に残し、接続の承認を ZRG に返し、ログオンの直後の確認（認証アプリの 6 桁）を確かめるプラグイン（ExmentZRG）と、現在の IP から RDP 接続の承認を作り、認証アプリを登録する画面のプラグイン（ExmentZRGConnect。下の「いまつなぐ」「ログオンの確認」）。設計は 設計メモ（公開版には入れていない）。**非公開**（ZRG といっしょにお客様へ渡す。公開の exment-plugins には置かない）。

- Exment 7.3 以上。型は `api`（ZRG から）と `validator`（記録を直せない・消せない）。
- 版: 0.1.0（2026-11-30）

## 入れる

1. `ExmentZRG` フォルダーを zip にして、Exment の「管理者設定」→「プラグイン」でアップロードする。
2. 表は、API が初めて呼ばれたときに作られる（`POST …/zrg/setup` でも作れる）: ZRG の PC（zrg_machine）・ZRG の記録（zrg_event）・ZRG の記録の鎖の先（zrg_record_digest）・ZRG の接続の承認（zrg_approval）。ユーザーの表には項目「Windows のアカウント（ZRG）」（`zrg_windows_account`）を足す（Z-12）。ログオンの確認の登録（zrg_totp。メニューには出さない）も作る（Z-12 の (b)）。前に表を作ったサイトでは、次に API が呼ばれたとき（か `zrg/setup`）に、承認の `start_by`（開始期限）・ユーザーの項目・zrg_totp が足される。
3. ZRG 用のユーザーを作り、このプラグインを使える役割グループに入れる。そのユーザーで **API キー**（7.3 の「API キー」）を作る。
4. ZRG の PC で、`appsettings.json` の `ExmentApiUrl` を `https://<サイト>/admin/api/plugins/exment_zrg` にし、`tools/set-token.ps1` で API キーを入れる。ZRG のコードは変えなくてよい。

## API

| 道 | 中身 |
| --- | --- |
| `POST zrg/events` | ZRG が送る JSON の配列（1 件の object も可）。答えは `{"saved","unknown","invalid"}`。1 回に 2000 件まで（超えたら 413） |
| `GET zrg/approvals?machine=<PC の名前>` | その PC（と、PC の名前が空の承認）の、承認済み・開始していて期限が切れていないもの。`action`・`user_name`・`remote_address`・`expires_at`。開始期限のある承認だけ `start_by` も（Z-12。開始期限が過ぎても `expires_at` までは返す。使うかどうかは ZRG が、その IP からのログオンがあったかで決める） |
| `POST zrg/setup` | 表を作る（あれば何もしない） |
| `POST zrg/verify` | ログオンの直後の確認（Z-12 の (b)）。ZRG が `{machine_name, user_name, code, session_id, source_address}` を送る。答えは `{"result": "ok" \| "invalid" \| "locked" \| "not_enrolled" \| "ambiguous"}`。形の違う問い合わせは 400、秘密が読めない（`APP_KEY` を変えた）ときは 500（ZRG はどちらも「Exment に届かない」とする）。秘密・コードは答え・記録・ログに出さない |

- 知らない `event_type` も断らずに残す（`unknown_type` に印、送られた JSON は `payload` に全部）。ZRG を先に新しくしても記録はなくならない。
- `RecordDigest` は zrg_record_digest にも書き、PC ごとの最後の鎖の先（新しいものだけで上書き）を zrg_machine に書く。`ZRGAgent.exe --verify <フォルダー> --digest <連番:ハッシュ>` に使う。
- 承認の期限（`expires_at`）を決めないときは、承認した日の終わり（23:59:59）まで。

## いまつなぐ（ExmentZRGConnect。Z-12）

現在の IP から ZRG の PC へ RDP 接続の承認を、利用者が自分で作る画面（`https://<サイト>/admin/plugins/exment_zrg_connect`）。設計は 設計メモ（公開版には入れていない） の 5.1。型は `page`、版 0.1.0。ExmentZRG の表を使うので、ExmentZRG を先に入れる。

ExmentZRG に page を足さず別のプラグインにしたのは、page と api の道の頭が同じ `admin/plugins/exment_zrg` になり、config.json の道（`zrg/events` など）が両方に作られてぶつかるため。

入れる:

1. **Exment の 2 段階認証を有効にする**: `.env` の `EXMENT_LOGIN_USE_2FACTOR=true` と、「ログイン設定」の 2 段階認証。方式は Google Authenticator（TOTP）をすすめる（メールは、メールの箱を取られると破れる）。
2. `ExmentZRGConnect` フォルダーを zip にしてアップロードする。このプラグインを使える役割グループに、ZRG を使う人を入れる。
3. 自分で承認してよい人の役割グループを作る（名前〈role_group_name〉は既定 `zrg_self_connect`。プラグインの設定で変えられる）。
4. ZRG を使う人のユーザーの「Windows のアカウント（ZRG）」に、ZRG の PC にログオンするアカウント（`DOMAIN\user`・`user`・UPN の `user@corp.example`）を**管理者が**入れる。画面では選ばせない（他人の名前で申請させない）。ふつうの利用者には、ユーザーの表を直す権限を渡さない。
5. Exment の前にリバース プロキシ（ロード バランサー）があるときは、Exment が本当の接続元を見られるよう、`.env` の `ADMIN_TRUST_PROXY_IPS`（と `ADMIN_TRUST_PROXY_HEADERS`）を設定する。そうしないと、プロキシの IP で承認ができてしまう（画面の「いまの IP」で確かめる）。
6. ZRG の API キーのユーザー（ZRG 用）は 2 段階認証を通らないので、画面のログインをさせない（パスワードを渡さない）。

動き:

- 画面で PC（zrg_machine にある PC だけ。「全部の PC」は選べない）・使う時間（既定 2 時間。最長 8 時間）・理由（200 字まで）を選んで押すと、`zrg_approval` を 1 行作る。`remote_address` は Exment が見た接続元（`request()->ip()`）、`user_name` はユーザーの「Windows のアカウント（ZRG）」。どちらかがなければ作らない。
- **自己承認**（すぐ承認済み）になるのは、次の全部のときだけ: Exment の 2 段階認証が有効、このログインが 2 段階認証を通った、Exment のパスワードでログインした（SSO・LDAP でない。SSO は Exment の 2 段階認証を通らず、LDAP は効くかをまだ確かめていないため）、自分で承認してよい人の役割グループに入っている。自己承認の行は `status=approved`・`valid_from` いま・`start_by` いま＋15 分・`expires_at` いま＋時間。
- それ以外は**申請**（`status=requested`）。`expires_at` は申請から時間ぶん（承認が遅れると短くなる。長くはならない）、`start_by` は入れない（承認者が入れてもよい）。承認者は今までどおり（Z-07）承認する。
- ZRG は、`start_by` までにその IP から RDP のログオンがなければ許可を外す（`expires_at` の前でも）。ログオンがあれば `expires_at` まで。
- 作ったことは zrg_event に `ConnectNow`（`reason` は `SelfApproved` か `Requested`）で残す。ZRG が開始期限で外したことは `ApprovalStartExpired` で届く。
- プラグインの設定: 自分で承認してよい人の役割グループの名前（既定 `zrg_self_connect`）・使える時間の既定（2）・最長（8。1〜24）・開始期限の分（15。1〜60）。読めない値は既定。
- 決まり（`ConnectNow.php`）は Exment なしで試せる: `php exment-plugin/tests/ConnectNowTest.php`。ログオンの確認の決まり（`ExmentZRG/LogonTotp.php`）は `php exment-plugin/tests/LogonTotpTest.php`（RFC 4226・RFC 6238 の試しの値で）。ゲートウェイの役の ZRG が送る `GatewayConnection` の取りこみ（`ZrgStore::save`。DB は差しかえる）は `php exment-plugin/tests/GatewayIngestTest.php`（入力は `ZRG.Tests/Fixtures/Gateway/payload.json`）。
- **まだ実物の Exment では確かめていない**（Exment の 2 段階認証・SSO と LDAP のとき・プロキシの後ろの IP・ユーザーの項目の作り方。設計メモ の 7 章の 1〜3）。

## ログオンの確認（Z-12 の (b)）

ZRG の PC の設定 `LogonVerification=Totp` のとき、RDP のログオン・再接続のあとに ZRG が窓で認証アプリの 6 桁を聞き、ExmentZRG の `zrg/verify` で確かめる。**TOTP の秘密は Exment に置き、PC には渡さない**（設計 設計メモ の 6 章の 9）。Exment のログインの 2 段階認証（Google Authenticator）とは別の登録（Exment 本体の中の秘密は使わない。本体の作りに頼らないため）。

- 確かめ方（`LogonTotp.php`）: RFC 6238（HMAC-SHA1・30 秒・6 桁、秘密は 20 バイト）。時刻のずれは前後 1 つ（30 秒）まで。**同じコードは 1 回だけ**（通ったコードの時間の番号より前・同じものは断る。登録のときに入れたコードも使えない）。**続けて 5 回違えたら 15 分止める**（止めている間は正しい 6 桁でも `locked`。止めたことは zrg_event に `LogonTotpLocked`）。正しいコードで数え直し。
- 利用者は、ユーザーの「Windows のアカウント（ZRG）」で探す（ZRG と同じ比べ方。`DOMAIN\user`・`user`・UPN）。合う Exment のユーザーが 2 人以上いれば `ambiguous`（どの秘密か決めない。管理者が直す）、いなければ・登録がなければ `not_enrolled`。
- 秘密は表 zrg_totp に Laravel の暗号化（`APP_KEY`）で置く。zrg_totp は画面・データの API から作れず直せない（管理者も。`PluginValidator`）。消すことはできる（スマホをなくした人の登録を管理者が消し、その人が登録しなおす）。`APP_KEY` を変えると読めなくなる（その人たちは登録しなおす）。Exment のサーバーの管理者（`APP_KEY` と DB を持つ人）は秘密を戻せる（設計 5.4 の (ii) の弱い点）。
- ZRG の API キーのユーザーは `zrg/verify` を呼べる（このプラグインを使える役割グループ）。回数の制限は利用者ごとなので、キーを持つ人が総当たりしても 15 分に 5 回まで。

登録（ExmentZRGConnect の画面の下の「ログオンの確認（認証アプリ）」）:

1. 「登録する」を押すと、新しい秘密を QR コード（と手で入れる鍵）で見せる。認証アプリで読む。
2. 認証アプリの 6 桁を入れて「登録を終える」。合えば保存し、zrg_event に `LogonTotpEnrolled` を残す。始めてから 10 分・5 回までに終えないと、やりなおし（秘密はそれまでセッションに暗号化して置く）。
3. 「登録しなおす」（前の登録は使えなくなる）・「登録を取り消す」（`LogonTotpRemoved`）もここ。
- 登録・取り消しができるのは、いまつなぐの自己承認と同じく、**Exment の 2 段階認証が有効で、このログインが 2 段階認証を通り、Exment のパスワードでログインした人**（SSO・LDAP の人はできない。Exment のパスワードを盗んだだけの人が自分の認証アプリを登録できないように）で、「Windows のアカウント（ZRG）」が入っている人だけ。役割グループは問わない。
- QR コードは Exment に入っている simple-qrcode で作る（作れなければ鍵だけを見せる）。
- **まだ実物の Exment では確かめていない**。

## 記録は直せない・消せない

zrg_event と zrg_record_digest は、画面からもデータの API からも、作る・直す・消すができない（管理者も。`PluginValidator`）。書くのはこのプラグインの API だけ。Exment の 7.3 のリーガルホールドはデータのアーカイブとファイル共有のもので、表の行には使えないため、プラグインの検証で止めている。データベースを直接さわれる人は消せるので、ZRG の PC の記録（session_* の manifest）と、ここに残る鎖の先を比べて見つける（README の Z-10）。

## 確かめたこと（2026-11-30、Exment 7.3.0-rc7 の手元のサイト）

- 7 種類（今の 6 種類と知らない種類）と、形の正しくないもの 2 つを 1 回で送る → saved 7・unknown 1・invalid 2。1 件の object も受ける。キーなしは 401。
- 承認 4 つ（この PC・承認・期限なし／全部の PC・承認・期限切れ／この PC・申請中／ほかの PC・承認）→ この PC には 1 つ目だけ、期限はその日の 23:59:59。
- データの API で、記録を直す・消す・作る → どれも断られ、記録はそのまま。
- 鎖の先: 古い時刻のものでは PC の最後の鎖の先を上書きせず、新しいもので上書きする。

## ライセンス

このフォルダー（Exment のプラグイン）は、Exment（GPL-3.0）の中で動くため、GNU General Public License バージョン 3 です（[LICENSE](LICENSE)）。ZRG の本体（ZRGAgent・ZRGMonitor・ZRGVault）は Apache License 2.0 です。
