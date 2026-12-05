# ZRG の動きの詳しい説明

ZRG（Zero-trust RDP Guard）の各機能の動き・設定・Exment との連携の詳しい説明です。概要は [README.md](../README.md) を見てください。文中の Z-xx は機能の整理番号です。

## 中身

| プロジェクト | 中身 |
|---|---|
| `ZRGAgent/` | Windows サービス（`ZRGAgent`）。RDP のセッションの監視（`RdpSessionMonitor`）、Windows Firewall で RDP のポートを開け閉めする（`FirewallService`）、許可する IP の一覧のファイルの監視（`WhitelistWatcher`。Exment と連携しないときに使う）、記録の exe の起動（`SessionLauncher`）。設定は `appsettings.json` の `ZRG` |
| `ZRGMonitor/` | セッションの中で動く記録の exe。画面のキャプチャ（変化したときだけ）・キー入力（パスワードの欄は数だけ。Z-04）・クリップボード・ファイルのコピー（Z-09） |
| `ZRG.Tests/` | ZRGAgent と ZRGMonitor のテスト（xUnit）。Windows の Firewall・イベントログ・キーのフックには触らない |
| `tools/install.ps1`・`uninstall.ps1` | ビルドして `C:\ZRG` に置き、サービスを登録する・消す（管理者の PowerShell） |
| `tools/set-token.ps1` | Exment の API のトークンを DPAPI で守って `C:\ZRG\appsettings.json` に書く（管理者の PowerShell） |
| `Release/` | リリース（dotnet publish → 配布フォルダー → 署名 → zip → サイト）の `release.ps1` と手順（README.md）。 |

許可する IP（`whitelist.txt`・Exment の承認。Z-17）:

- 1 行（1 件）に IPv4・IPv6・CIDR を 1 つ（例 `192.0.2.10`・`2001:db8::1`・`192.0.2.0/24`）。`#` で始まる行はコメント。
- 正しい形のものだけを、正規化して（IPv6 は小文字の短い形、CIDR はネットワークのアドレス、/32・/128 は IP だけ）Firewall に渡す。`any`・空白・カンマ・引用符・`/0`（全部に開く）・行の後ろのコメントは断り、ログに理由を出す。
- 同じ IP の許可の規則は 1 つだけ（もうあれば足さない）。取り消したら忘れる。

Exment の承認（Z-07。`GET {ExmentApiUrl}/zrg/approvals?machine=<PC の名前>`。Exment の側は `exment-plugin/ExmentZRG`）:

- 各承認は `action`（`allow`・`revoke`）・`user_name`・`remote_address`・`expires_at`（期限。ISO 8601。ExmentZRG は承認済み・開始済み・期限内のものだけを返し、承認する人が決めないときは承認した日の 23:59:59）。認証は `Authorization: Bearer <API キー>`。PC の名前は URL に合わせて符号にする。
- `allow` の IP を `ZRG-RDP-Allow-<IP>` で開け、開けた IP と期限を覚える。同じ IP の承認がいくつもあれば、いちばん遅い期限（期限のないものがあれば期限なし）。
- **期限が来たら許可の規則を外す**（ポーリングごと。Exment につながらないときも期限で外す）。**一覧から消えた承認**（期限が来た・取り消した）の許可も、次に一覧を読めたときに外す。読めなかったとき（Exment が止まっている・エラー）は、一覧から消えたとはみなさない。外したことは `events_<日付>.log` に残す。
- `revoke` は、同じ IP に有効な `allow` がなければ閉じる（ExmentZRG は取り消しを 24 時間返すので、書くのは 1 度）。
- whitelist にある IP の規則は外さない（いまは whitelist はスタンドアロン、承認は Exment 連携のときだけなので、両方が同時に効くことはない。合わせたときのため）。
- `expires_at` が**読めない承認は使わない**（期限のない許可にしないため。開けず、開けていたら外す。警告は 1 度）。`null`・空・項目なしは期限なし（前の形の承認）。時差のない時刻はその PC の時刻、日付だけはその日の 23:59:59。もう期限の過ぎた承認は開けない。
- 承認で足す規則には、説明（Description）に**印と期限**を書く（`ZRG approval; expires=2026-11-30T23:59:59+09:00`、期限なしは `expires=none`。期限が変わったら `netsh advfirewall firewall set rule … new description=…` で書きかえる）。手元の別のファイルには残さない（規則と期限が離れないように）。
- **起動のとき**、Firewall の受信の規則を COM で読み（読むだけ）、名前が `ZRG-RDP-Allow-<IP>` で印のあるものを、前の起動で開けたものとして覚える。**期限の過ぎたものは、Exment が読めなくてもすぐ外す**（そのあとも、Exment が読めない間はポーリングごとに期限で外す）。期限内・期限なしのものは許可したものとして数え、**はじめて一覧を読めたときに、一覧にないものを外す**。Exment が読めないうちは、期限なしのものは外さない。
- 印のない `ZRG-RDP-Allow-*`（whitelist・前の版・管理者が手で作ったもの）と whitelist の IP の規則は、承認の期限・一覧では外さない（印のないものは起動のときに一覧を警告に出す。いまの承認にある IP なら、そのとき印を付ける）。whitelist で足す規則には印を付けない。
- **開始期限（`start_by`。Z-12 の「いまつなぐ」）**: 承認に `start_by`（ISO 8601。読み方は `expires_at` と同じ）があれば、その時までにその IP（CIDR ならその中の IP）からの RDP のログオン（4624 の種類 10・LocalSessionManager の 21・25。ログオンの時刻が `start_by` 以前のもの）がなければ、`expires_at` の前でも許可の規則を外し、`events_<日付>.log` と Exment（`event_type: ApprovalStartExpired`）に出す。そのあと一覧に同じ承認があっても使わない（開けない・利用者の判定にも使わない）。ログオンがあれば `expires_at` まで開けておく。同じ IP に開始期限のない承認もあれば外さない。`start_by` が**読めない承認は使わない**。規則の説明に `; startby=<時刻>`（ログオンのあとは `; started` も）を足し、起動し直したときに読む（止めている間に開始期限が過ぎ、ログオンの印がないものは外す）。ゲートウェイの IP の承認は、ゲートウェイから来たその利用者のログオンで数える。**`start_by` のない承認は今までと同じ**。
- **承認の利用者の照合（`ApprovalRequiresUser`。Z-12。既定 false で今のまま）**: `true` にすると、承認で開けた IP から来たログオン・再接続（4624 の種類 10・21・25。失敗〈4625〉は見ない）で、ログオンした人がその IP の承認のどれの `user_name` とも合わなければ、許可していない接続（下の Z-05）とする（`Detect` は知らせる、`Block` はその IP を閉じてセッションを切る。文に「承認の利用者と違う」、Exment には `reason: ApprovalUserMismatch`）。`user_name` が空の承認は IP だけ（いまの承認との互換）。利用者の比べ方は承認の期限と同じ（UPN〈`user@corp.example`〉は `@` の前の名前で比べ、両方 UPN なら全部で比べる）。前の起動で開け、まだ一覧を読めていない IP は、利用者が分からないので許さない。whitelist の IP・ゲートウェイから来た接続には関係しない。`true` のときは、開始期限も承認の利用者のログオンでだけ数える。Exment 連携のときだけ効く。

ログオンの直後の確認（`LogonVerification`。Z-12 の (b)。**既定 `Off` で今のまま**。）:

- `Totp` にすると、RDP のログオン・再接続（LocalSessionManager の 21・25。接続元が IP のもの）のたびに、そのセッションに確認のウィンドウ（ZRGMonitor を `--logon-verify` で起動。`EnableMonitor` に関係なく出す）を出し、認証アプリの 6 桁を聞く。6 桁はパイプ（`\\.\pipe\ZRG-Verify-<セッション>`。そのセッションの利用者だけがつなげ、送り手のセッション番号も確かめる）でサービスに渡り、サービスが Exment（ExmentZRG の `POST zrg/verify`）に確かめてもらう。**TOTP の秘密は Exment にあり、PC には来ない**（決めたこと 9）。利用者は認証アプリを ExmentZRGConnect の画面で登録する（exment-plugin/README.md）。
- **判定はサービスだけ**: `LogonVerificationSeconds`（既定 60。15〜600。窓を出してから数える）のうちに「通った」が来なければ通らなかったものとする（窓を閉じる・ZRGMonitor を殺しても通らない）。5 回違えたら（形の違うものも数える）時間を待たずに通らなかったものとする。Exment の側も、同じ人が続けて 5 回違えたら 15 分止める（そのあいだは正しい 6 桁でも通らない）・同じコードは 1 回しか使えない・時刻のずれは前後 30 秒まで。
- 求めないもの: コンソール（接続元が IP でない）のログオン、`LogonVerificationExemptUsers` の利用者・グループ（書き方は `TimeLimitExemptUsers` と同じ。管理者の保守用）。**whitelist の IP からの接続にも求める**（決めたこと 7）。再接続（25）ではまた求める（違えた回数は続ける。時間は数えなおす）。サービスの起動のときにつながっている RDP のセッションにも求める（前に通ったかは分からないので）。切断（24）しても待ち続け、時間が来れば通らなかったものとする。確かめる前のログオフ（23）は記録だけ。
- 通らなかったとき: `Detect` は知らせるだけ（そのセッションに通知のウィンドウ、events と Exment に `LogonVerificationFailed`）。`Block` は `LogonVerificationFailAction` に合わせる: `Disconnect`（**既定。今の Block と同じ切断**。動いているものは残る）か `LogoffAndBlock`（ログオフし、接続元の IP を `ZRG-RDP-Block-<IP>` で閉じる。ゲートウェイの IP は閉じない。Exment に届かなかったためのときも IP は閉じない）。
- Exment に届かないとき（決めたこと 6）: `Detect` は確かめずに通して記録（`LogonVerificationSkipped`、`reason: ExmentUnavailable`）。`Block` は通さない（時間のうちに届けば通る）。ただし whitelist の IP からの接続は通して記録する（いまは whitelist はスタンドアロンだけで、`LogonVerification` は Exment 連携だけなので、Exment 連携では除外の利用者だけが通る。締め出しを防ぐには `LogonVerificationExemptUsers` とコンソールを使う）。
- 記録: events と Exment に `LogonVerified`（通った）・`LogonVerificationFailed`（`reason`: `Timeout`・`TooManyAttempts`・`Locked`・`NotEnrolled`・`AccountAmbiguous`・`ExmentUnavailable`・`SessionEnded`）・`LogonVerificationSkipped`（`ExemptUser`・`ExmentUnavailable`）。6 桁はどこにも書かない。
- スタンドアロン・読めない値は警告を出して `Off`（勝手に切らない）。`ExmentConfirm`（Exment の画面で押す形。設計の (b2)）はまだない。
- **ログオンのあとの確かめなので、単独では強くない**（確かめる前にスタートアップのプログラムなどが動く。設計 3.1）。(a)「いまつなぐ」の上に足す、ログオンごとの確かめとして使う。

Exment への送り方（`POST {ExmentApiUrl}/zrg/events`）: ExmentZRG は 1 回 2000 件まで（超えると 413）なので、2000 件ごとに分けて送る。それでも 413 なら半分に分けて送り直す（1 件で 413 なら送らない）。

RDP を閉じる（`AutoBlockOnStart`。Z-19）:

- `true` のとき、起動のときに Windows の「リモート デスクトップ」の受信の allow の規則（グループ `@FirewallAPI.dll,-28752`。TCP・UDP・シャドウ。表示の名前は言語で変わるので、グループで探す）を無効にする。受信の既定は「ブロック」なので、入れるのは ZRG の許可の規則 `ZRG-RDP-Allow-<IP>`（whitelist・承認）の IP だけになる。Exment 連携では、はじめの承認を読んで開けてから閉じる。
- 無効にした規則は置いた先の `zrg-firewall-state.json` に覚え（先に覚えてから無効にする。覚えられないときは何も変えない）、サービスを止めたときに有効に戻す。もともと無効だった規則は覚えないので、戻すときにも有効にしない。落ちたあとや `false` にしてから起動したときも、覚えているものを戻す。uninstall.ps1 は `ZRGAgent.exe --restore-firewall`（管理者）でもう一度戻してから、ZRG の規則（`ZRG-RDP-*`）を消す。
- サービスを止めている間は、Windows の既定の規則が戻るので、RDP は誰にでも開く（Firewall の既定の規則のとおり）。
- 前の版は、すべてのアドレスを block する `ZRG-RDP-Block` を足していた。Windows Firewall では block が allow より強いので、許可した IP も入れなかった。いまは足さず、起動のときに見つけたら消してログに出す（`AutoBlockOnStart` にかかわらず）。
- Z-05 の Block の IP ごとの block（`ZRG-RDP-Block-<IP>`）はそのまま（止めたい IP だけ。allow より強い）。
- ほかのアプリ・管理者が作った、RDP のポートを Any に開ける規則は触らない（Z-06 の P-02 で知らせる）。ZRG の許可の規則は TCP だけなので、閉じている間 RDP は UDP を使わず TCP でつながる。

許可していない接続（検知モードと遮断モード。Z-05）:

- whitelist・Exment の承認にない IP（CIDR も見る）からの RDP を「許可していない接続」とする。見るのは、RDP のログオン（4624 の種類 10）・セッションの開始と再接続（LocalSessionManager の 21・25）・RDP のログオンの失敗（4625 の種類 10。「試み」）。接続元が IP でないもの（コンソール・`LOCAL`・`-`）は見ない。`127.0.0.1` などのループバックも、許可していなければ許可していない接続になる（トンネルを通した接続を見逃さないため。要るなら whitelist に書く）。
- `Mode` で動きを選ぶ。`Detect`（既定）: 知らせるだけ（サービスのログに警告、`events_<日付>.log` に 1 行、Exment 連携なら `/zrg/events` に `event_type: UnauthorizedConnection` で送る）。`Block`: 知らせたうえで、その IP を Firewall で閉じ（規則 `ZRG-RDP-Block-<IP>`。IP ごとの block は allow より強い）、セッションの番号がわかるもの（LocalSessionManager の 21・25）は `WTSDisconnectSession` で切る。`Detect`・`Block` のほかの字は `Detect` として動き、警告を出す。
- `Block` で閉じた IP の規則は、消すまで残る（サービスを止めても残る）。動いている間に同じ IP を whitelist・承認で許可すると、閉じた規則を消してから開ける。それより前に閉じたものは、管理者が `netsh advfirewall firewall delete rule name="ZRG-RDP-Block-<IP>"` で消す。
- `Block` にする前に、自分が使う IP を whitelist・承認に入れておく（入れていないと、自分の接続も切られる）。スタンドアロンで whitelist が空のまま `Block` にすると、起動のときに警告が出る。
- Exment 連携のとき、承認はイベントの判定より先に読む（起動のときも先に 1 度読む）。

ゲートウェイから来た接続（接続先の PC の側。Z-11 の 5.1。）:

- `GatewayAddresses` に RDP のゲートウェイ（RD Gateway など）の IP・CIDR を書く（`,`・`;`・空白で区切る。whitelist と同じく確かめ、`any`・`/0` などは飛ばして警告）。**空（既定）なら今までとまったく同じ**（判定・Firewall・PolicyCheck のどれも変わらない）。
- ゲートウェイを通ると、接続元はすべてゲートウェイの IP になる。そこで、ゲートウェイの IP から来た接続は **IP でなく利用者で判定する**: whitelist・承認の IP では許さない（ゲートウェイの IP を whitelist に書いても「全員を許す」にならない）。許すのは、Exment の承認（`/zrg/approvals`）に、いま有効な（allow で、`expires_at` が読めて、まだ来ていない）承認がある利用者だけ。利用者は `user_name` で合わせる（比べ方は承認の期限〈Z-08〉と同じ: 大文字小文字は問わず、どちらかにドメインがなければ名前だけで比べる。4624・4625 は `TargetDomainName\TargetUserName`）。承認の `remote_address` は見ない（ゲートウェイが知らせる本当の接続元はまだ受け取らない。設計 6 章の 4「それまでは利用者だけで合わせる」）。
- **スタンドアロン（Exment なし）では、許す利用者の決め方がないので、ゲートウェイから来た接続はすべて許可していないものとして扱う**（起動のときに警告を出す）。
- 許可していない接続は `Mode` に合わせる（Z-05）。`Detect`: 知らせるだけ（文に「ゲートウェイ経由」と付く）。`Block`: セッションの番号がわかるもの（21・25）は切るが、**ゲートウェイの IP は閉じない**（閉じると承認のある利用者も含めて全員が入れなくなる）。
- 承認の期限（Z-08 の `ApprovalExpired`）も、ゲートウェイから来たセッションは利用者だけで承認を合わせる。ゲートウェイの IP が whitelist にあっても、承認の期限は効く。
- Firewall: 起動のときに、ゲートウェイの IP にだけ RDP を開ける（`ZRG-RDP-Allow-<ゲートウェイ>`、説明 `ZRG gateway`）。`AutoBlockOnStart` で Windows の「リモート デスクトップ」の規則を閉じる前に開ける。この規則は、承認の期限・一覧・取り消し・起動のときの承認の掃除（#29）と whitelist から消したときには外さない。`GatewayAddresses` から消したゲートウェイの規則（説明が `ZRG gateway` のもの）は、次の起動のときに外す（whitelist にあるものは外さない）。`GatewayAddresses` を空にしたときは何もしない（今の動きを変えないため）ので、前のゲートウェイの規則は管理者が `netsh advfirewall firewall delete rule name="ZRG-RDP-Allow-<ゲートウェイ>"` で消す。
- ゲートウェイの IP そのものを `remote_address` にした承認は、Firewall に触らず、利用者の判定にだけ使う。
- PolicyCheck の P-07 で、ゲートウェイ以外にも RDP が開いていないかを知らせる（下）。

ゲートウェイの役（RD Gateway のサーバーの側。Z-11 の 5.2。2026-12-04 に試しの VM〈Windows Server 2016、ドメインなし〉でゲートウェイ経由でつなぎ、ZRGAgent が読むイベント〈200・201・202・300・301・302・303・307〉の XML と `Win32_TSGatewayConnection` の形を確かめた。設計メモ の 5.2）:

- `Role` を `Gateway` にすると、RD Gateway のサーバーの上の ZRGAgent として動く。**既定は `Endpoint`（今までの動き。何も変わらない）**。読めない値は警告を出して `Endpoint`。
- `Gateway` では、RDP の Firewall の制御・ZRGMonitor・PolicyCheck・セッションの見張りはしない。`Microsoft-Windows-TerminalServices-Gateway/Operational` のイベント 200〜311（`GatewayEventParser`）を読み、`events_<日付>.log` と Exment（`/zrg/events`、`event_type: GatewayConnection`。`source_address` は本当の接続元、`target_machine` はつなぐ先の PC の名前〈FQDN は最初のラベル・大文字。IP なら空〉、`machine_name` はゲートウェイ）に出す。
- つないだ（302）・再認証（310）ときに、Exment のつなぐ先の PC の承認（`/zrg/approvals?machine=<つなぐ先>`）で判定する（利用者で合わせる。5.1 と同じ比べ方。`remote_address` が本当の接続元を含まなくても許し、記録に `ApprovedUserOnly` と残す）。承認のない接続は Exment に `UnauthorizedConnection`（`reason: GatewayNoApproval`・`via_gateway: true`）。`Mode=Block` なら WMI（`root\CIMV2\TerminalServices` の `Win32_TSGatewayConnection`）で切る: その人の RDG の接続がすべて承認のないものなら `DisconnectUser`、承認のある別の PC への接続があれば、その PC・その接続元の接続だけ `Disconnect`。承認が読めない・つなぐ先の名前が分からない（IP）ときは判定しない（切らない）。開始期限（`start_by`）は接続先の PC が見る。
- Exment 連携でないときは記録だけ（判定しない・切らない）。接続先の PC の ZRG もいまのまま切るので、二重に切っても困らない。ZRG は RDG の設定（CAP・RAP）を変えない。
- 定期の見直し `GatewayRecheckMinutes`（分。小数も可）: **既定 0（しない。上のイベントのときの判定だけ。今の動き）**。0 より大きければ、その間隔ごとに RDG のいまの接続（`Win32_TSGatewayConnection` の一覧）を 1 つずつ、つなぐ先の PC の承認で判定し直し（イベントのときと同じ判定）、承認のない（期限が過ぎた・取り消された・もとからない）接続を `Mode=Block` なら `Disconnect` で 1 つずつ切る（`DisconnectUser` でまとめては切らない）。`Detect` なら知らせるだけ。承認が読めない・Exment に届かない・利用者の名前が分からない・つなぐ先が IP のものは切らない。一度扱った接続は一覧から消えるまで切り直さず、記録も重ねない。1 回で扱うのは 10 件まで（残りは次の見直しで）。1 分未満は 1 分、1440 分より大きいものは 1440 分、読めない値・負は警告を出して 0。最初の見直しは起動の 1 間隔あと。Exment 連携でなければしない。Exment には `UnauthorizedConnection`（`reason: GatewayNoApproval`・`original_event_type: GatewayConnection.Recheck`・`recheck: true`）。

ポリシー違反の検知（この PC だけ。Z-06）:

- 起動のときと `PolicyCheckIntervalMinutes`（既定 60 分。0 以下なら起動のときだけ）ごとに、この PC の RDP の設定を**読むだけ**で調べ、違反をサービスのログ（警告）・`events_<日付>.log`・Exment（`/zrg/events` に `event_type: PolicyViolation`）に出す。**勝手に直さない**（レジストリ・Firewall の規則は変えない）。違反ごとに直し方の文を付ける。
- RDP が無効（`fDenyTSConnections` が 1）なら、ほかは問わない（「違反なし（RDP は無効）」）。グループ ポリシー（`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`）に値があれば、そちらを使う。
- 調べるもの: P-01（高）NLA が切れている（`WinStations\RDP-Tcp` の `UserAuthentication` が 0）。P-02（高）Firewall の受信の allow の規則で、RDP のポート（TCP）にかかり、リモートのアドレスが Any（`*`）のものがある（プログラムを決めた規則は svchost.exe のときだけ、サービスを決めた規則は TermService のときだけ、UWP のアプリの規則は除く。すべてのアドレスを止める block の規則があれば違反にしない）。P-03（高）Firewall が切れているプロファイルがある。P-04（低）RDP のポート（`PortNumber`）が 3389 のまま。P-05（中）ZRG の `RdpPort` と RDP のポートが違う（ZRG の規則が効かない）。P-06（中）ドライブのリダイレクトが許されている（`fDisableCdm` が 0、または値がない〈Windows の既定は許す〉。手元の PC のドライブ〈`\\tsclient\C` など〉を通るコピーは記録されない。Z-09）。P-07（Any を含むと高、ほかは中）`GatewayAddresses` を決めているのに、ゲートウェイ以外のアドレスにも RDP を許可する規則がある（P-02 の Any に加え、リモートのアドレスがゲートウェイの IP・CIDR に収まらない allow の規則。`LocalSubnet` などの言葉・読めない書き方は外とみなす。whitelist・承認で開けた `ZRG-RDP-Allow-<IP>` も出る。すべてのアドレスを止める block の規則があれば出さない。`GatewayAddresses` が空なら出さない。Z-11）。
- 読めなかったもの（権限・値がない）は「ポリシーの確認: … が読めない」と出し、違反にはしない。
- 読み方: レジストリは HKLM を読むだけで開く。Firewall は COM（`HNetCfg.FwPolicy2`）の規則を読むだけ（netsh の表示は言語で変わるので使わない）。

接続の時間の制限（Z-08）:

- **既定は制限なし**（`AllowedHours` が空・`MaxSessionMinutes` が 0 以下なら何もしない）。管理者が書いたら効く。ただし Exment 連携のときは、**承認の期限（`ApprovalExpired`）はこの 2 つが空でも効く**（下）。

| 項目 | 中身 | 既定 |
|---|---|---|
| `AllowedHours` | 接続できる時間帯。例 `Mon-Fri 08:00-20:00; Sat 09:00-12:00`。空なら時間帯の制限なし | 空 |
| `MaxSessionMinutes` | 1 回の接続の長さの上限（分）。0 以下なら制限なし | 0 |
| `TimeLimitWarnMinutes` | 期限の何分前にそのセッションへ知らせるか（`,` で区切る）。空なら前もって知らせない | `10,1` |
| `TimeLimitExemptUsers` | 制限しない利用者・グループ（`DOMAIN\user`・`user`・グループの名前を `,` か `;` で区切る）。管理者の保守用 | 空 |

- `AllowedHours` の書き方: 「曜日 時間帯」を `;` で区切る。曜日は `Mon`・`Tue`・`Wed`・`Thu`・`Fri`・`Sat`・`Sun`（大文字小文字は問わない）か `Daily`。範囲（`Mon-Fri`。`Fri-Mon` のように週をまたいでもよい）と `,` の並べ（`Mon,Wed,Fri`）が書ける。時間帯は `HH:mm-HH:mm`（`,` で並べられる。例 `Mon-Fri 08:00-12:00,13:00-20:00`）。終わりは `24:00` も書ける（一日中は `00:00-24:00`）。時刻は、その PC の時刻（タイムゾーン）で見る。
- **日をまたぐ時間帯も書ける**: 終わりが始まりより前なら、次の日の朝まで（`Mon-Fri 22:00-06:00` は月の 22 時〜火の 6 時 … 金の 22 時〜土の 6 時。曜日は始まりの日）。時間帯がつながっているとき（`Mon 00:00-24:00; Tue 00:00-12:00`）は、続けて 1 つとみなす。
- 読めない書き方（曜日・時刻のまちがい、`08:00-08:00` のような始まりと終わりが同じもの、`24:00` の始まり）は、起動のときにどこが読めないかを警告に出し（サービスのログと `events_<日付>.log`）、**時間帯の制限なしで動く**（`MaxSessionMinutes` は効く）。`TimeLimitWarnMinutes` が読めないときは `10,1` で動く。
- 数え方: RDP のセッションの開始（LocalSessionManager の 21）と再接続（25）から数える。**再接続は数え直す**。切断（24）・ログオフ（23）で止める。サービスの起動のときは、いまつながっている RDP のセッションを WTSEnumerateSessions で拾い、つないだ時刻（WTSSessionInfo の ConnectTime）から数える。コンソール（接続元が IP でない・RDP でないセッション）は見ない。
- 期限は「時間帯の終わり」・「つないだ時刻 + `MaxSessionMinutes`」・「承認の期限」のいちばん早いもの（同じ時刻なら時間帯・長さのほう）。時間帯の外につないだら、すぐに超えたことにする（前もっての知らせは出ない）。つないでいる間に時間帯が終わったら、その時刻に超えたことにする。
- 前もって: 期限の `TimeLimitWarnMinutes` 分前に、そのセッションに WTSSendMessage で通知のウィンドウを出す（サービスから直接。ZRGMonitor は要らない）。それぞれ 1 回だけ。いくつも過ぎていたら（時間帯の終わりの間際につないだなど）1 回にまとめる。events にも `SessionTimeLimitWarning` で残す。
- 超えたら `Mode` に合わせる。`Detect`: 知らせるだけ（そのセッションにも「過ぎました」の窓を出す）。`Block`: WTSDisconnectSession で切る（**ログオフはしない**ので、開いていたものは残る。IP は閉じない）。どちらも 1 つの接続につき 1 回だけ、サービスのログ（警告）・`events_<日付>.log`（`SessionTimeLimit<TAB>reason=…<TAB>session=…<TAB>user=…<TAB>from=…<TAB>started=…<TAB>deadline=…<TAB>mode=…<TAB>action=…`）・Exment（`/zrg/events` に `event_type: SessionTimeLimit`。`reason`〈`OutsideHours`・`MaxDuration`・`ApprovalExpired`〉・`session_id`・`user_name`・`source_address`・`started_at`・`deadline`・`mode`・`action`・`session_disconnected`・`machine_name`）に出す。
- 切られたあとにつなぎ直すと、長さは数え直す（つなぎっぱなしを防ぐのがねらい。1 日の合計で見たいときは別の課題）。時間帯の外なら、つなぎ直してもすぐ切る。
- `TimeLimitExemptUsers` の名前は、ドメインつき（`CONTOSO\admin`）ならドメインまで同じもの、ドメインなし（`admin`）なら利用者の名前だけで比べる。グループは、そのセッションの利用者のトークンで見る（UAC で絞られた管理者のトークンでは `Administrators` に入っていないと見えることがあるので、除外用のグループを作るのがよい）。
- **承認の期限（`ApprovalExpired`。Exment 連携のとき）**: 承認（`/zrg/approvals`）の `user_name`・`remote_address` と、セッションの利用者・接続元の IP が合うものを探し、その `expires_at` を期限の候補にする。利用者は、どちらかにドメインがなければ名前だけで比べる（大文字小文字は問わない）。IP は承認の CIDR に入れば合う。いくつも合えば、いちばん遅い期限（期限のない承認が合えば期限なし）。合う承認がないセッションは、承認の期限では切らない（許可していない接続は Z-05 が見る）。
  - 知らせは同じ（`TimeLimitWarnMinutes`、既定 10 分前・1 分前。「あと n 分で承認の期限が切れます」）。超えたら `Mode` に合わせる（Detect は知らせるだけ、Block は切断）。
  - 承認が延びたら（新しい `expires_at`）、その期限で見直す（知らせもやりなおす。Detect で過ぎたあとでも、また見る）。Exment が返さなくなった承認も、期限から 1 日は覚えておき、その期限で切る（取り消しで早めることはしない。取り消した IP の許可の規則は外れる）。
  - **whitelist の IP（CIDR も）からのセッションは、承認の期限では切らない**（whitelist が優先）。
  - **`TimeLimitExemptUsers` の利用者・グループは、承認の期限でも切らない**（保守の人を外すため）。
  - サービスの起動のときに拾ったセッションは、接続元を WTSClientAddress（IPv4）で読む。読めない（IPv6 など）ときは、利用者の名前だけで合わせる。
  - 期限が来た承認の Firewall の許可の規則を外すのは、上の「Exment の承認」（`Mode` にかかわらず外す。いまのセッションは切らない）。
- Exment の側（`SessionTimeLimit` を受けて保存する）は ExmentZRG 0.1.0（`exment-plugin/`）。実機での確かめはまだ。

設定（`ZRGAgent/appsettings.json` の `ZRG`）: `ExmentApiUrl`・`ExmentApiTokenProtected`（Exment の API。記録の鎖の先〈RecordDigest〉もここに送る。Z-10）、`PollIntervalSeconds`、`RdpPort`、`AutoBlockOnStart`（起動のときに RDP を閉じ、許可した IP だけを通す。Z-19）、`Mode`（`Detect`・`Block`。Z-05）、`ApprovalRequiresUser`（直接の接続でも承認の `user_name` とログオンした人を合わせる。既定 false で今のまま。Z-12）、`LogonVerification`・`LogonVerificationSeconds`・`LogonVerificationExemptUsers`・`LogonVerificationFailAction`（ログオンの直後の確認。既定 `Off` で今のまま。Z-12 の (b)）、`GatewayAddresses`（RDP のゲートウェイの IP・CIDR。ここから来た接続は利用者で判定。空なら今のまま。Z-11）、`Role`（`Endpoint`〈既定。今のまま〉・`Gateway`〈RD Gateway のサーバーの上で動かす。Z-11 の 5.2〉）、`GatewayRecheckMinutes`（`Role=Gateway` の定期の見直しの間隔〈分〉。既定 0 でしない。Z-11 の 5.2）、`PolicyCheckIntervalMinutes`（Z-06）、`EnableMonitor`、`MonitorOutputDir`、`CaptureIntervalSeconds`、`RecordRetentionDays`・`RecordMaxTotalMB`・`RecordActiveMinutes`（記録〈session_* のフォルダー〉を残す日数〈既定 90〉・合計の上限 MB〈既定 10240〉・記録中とみなして消さない分〈既定 60〉。1 時間ごとに古いものから消す。0 以下でその条件を使わない。Z-10）、`RecordingNoticeTitle`・`RecordingNoticeMessage`（記録の通知の文。Z-03）、`AllowedHours`・`MaxSessionMinutes`・`TimeLimitWarnMinutes`・`TimeLimitExemptUsers`（接続の時間の制限。既定は制限なし。Z-08）、`FileCopyHashMaxMB`・`FileCopyWatchFolders`・`FileCopyMatchMinutes`（ファイルのコピーの記録。Z-09）。

記録の守り（Z-10 の 2 段目）:

- ZRGMonitor（利用者のアカウントで動く）は記録をファイルに書かず、名前つきパイプ `\\.\pipe\ZRG-Record-<セッション番号>` でサービス（ZRGAgent、SYSTEM）に送る。書くのはサービスだけ。
- 記録のフォルダー `session_<番号>_<日時>` は、サービスが作るときから SYSTEM・Administrators だけの権限（上からの継承は切る）。**記録されている利用者は、自分の記録を読めない・消せない・変えられない**（管理者は消せる）。
- パイプはサービスが ZRGMonitor を起動する前に作り、そのセッションの利用者だけに書くのを許す（新しいインスタンスは作らせない）。つないできたプロセスのセッション番号を確かめ（GetNamedPipeClientSessionId）、ちがえば断る。送ってよい名前は `keyboard.log`・`clipboard.log`・`filecopy.log`・`notice.log`・`monitor_error.log`・`screenshots/<日時>.jpg` だけ。
- サービスにつなげないときは、ZRGMonitor は記録しない（利用者が書ける場所に残さない）。
- session_* ごとに `manifest.tsv`（ハッシュの鎖）をサービスが書く。1 行は「連番・日時・ファイル名・大きさ・SHA-256・前の行のハッシュ」。キャプチャは書いたとき、ログ（keyboard.log など）は 1 分ごとと閉じるときに、その時点のファイル全体を 1 行にする。`events_<日付>.log` は行の終わりに鎖のハッシュ（`<TAB>#<64 字>`）を付け、ファイルを SYSTEM・Administrators だけにする。
- 確かめ: `ZRGAgent.exe --verify <session_* | MonitorOutputDir | events_*.log> [--digest <連番>:<ハッシュ>]`（管理者で）。削除された・変わった・追加された（manifest にない・あとから追記された）・鎖が切れた（行を消した・変えた・入れかえた・足した）を一覧にする。終わりの値: 0 問題なし、2 見つかった、1 調べられない。記録中のフォルダーは、区切りの前に書いたログが「追加された」と出る（閉じれば載る）。
- 鎖ごと作り直されたら（管理者なら作れる）、`--verify` だけでは分からない。`--digest` に Exment に送った鎖の先を渡すと比べる。
- 鎖の先（manifest のいちばん新しい行の連番とハッシュ）を、1 時間ごと（変わったものだけ）・セッションの終わり・サービスを止めたときに、`events_<日付>.log`（`RecordDigest<TAB>reason=…<TAB>folder=…<TAB>digest=<連番>:<ハッシュ>`）と Exment（`/zrg/events` に `event_type: RecordDigest`。`session_id`・`folder`・`seq`・`hash`・`reason`〈`hourly`・`session_end`・`service_stop`・`retention_deleted`〉・`machine_name`）に出す。
- 保存期間・容量で session_* を消したときも、消す前の鎖の先を `reason=retention_deleted` で events と Exment に出す（「正しく消した」と「勝手に消された」を分ける。manifest がない古い記録は `digest=なし`）。
- Exment を使わない（`ExmentApiUrl` が空）ときは events だけ。events ごと消されたり作り直されたりすると分からない（外に写しがないため）。
- Exment の側は ExmentZRG（`exment-plugin/`）: `RecordDigest` を zrg_record_digest に残し、PC ごとの最後の鎖の先を zrg_machine に書く（古い時刻のものでは上書きしない。2026-11-30 に手元の Exment 7.3.0-rc7 で確かめた。exment-plugin/README.md）。

記録される人への通知（Z-03）:

- 画面・キー入力・クリップボードの記録（`EnableMonitor`）は、ZRGMonitor の起動のときに、そのセッションの画面に通知のウィンドウ（いちばん前、OK で閉じる）を出してから始める。窓を出せない・文がないときは記録しない（`notice.log` に「記録しません: 理由」と出て、ZRGMonitor は終わる）。
- 文は `RecordingNoticeTitle`（題名）・`RecordingNoticeMessage`（本文。改行は JSON の `\n`）で変えられる。空なら既定の文（「このパソコンの管理者の決まりにより、このセッションの画面・キー入力・クリップボードを記録します。…」）。変えたら `Restart-Service ZRGAgent`（次に起動する ZRGMonitor から）。
- ZRGMonitor はそのセッションの人の権限で動き、`C:\ZRG\appsettings.json` を読めない（読ませない）ので、Agent が文を引数（JSON を base64）で渡す。秘密は入れない。
- 記録の場所（`session_<id>_<時刻>`）の `notice.log` に、通知を出したこと・閉じたこと（OK）を残す。
- 記録は窓が出たときに始める（OK を待たない）。いまは「知らせるだけ」で、「同意しない」は選べない。

ファイルのコピーの記録（`filecopy.log`。Z-09）:

- **ファイルの中身は残さない**。残すのは名前・大きさ・日時・SHA-256 まで。記録は ZRGMonitor がパイプでサービスに送り、session_* の `filecopy.log`（manifest に載る）・`events_<日付>.log`・Exment（`/zrg/events`）に出す。

| 項目 | 中身 | 既定 |
|---|---|---|
| `FileCopyHashMaxMB` | SHA-256 を計算するファイルの大きさの上限（MB）。超えたら計算せず `skipped=too_large`（大きいので省いた）と書く。0 以下なら計算しない（`skipped=disabled`） | 200 |
| `FileCopyWatchFolders` | 持ちこみを見るフォルダーに足すもの（`;` で区切る。`%USERPROFILE%` などは、そのセッションの利用者で読む）。その利用者のデスクトップ・ドキュメント・ダウンロードはいつも見る | 空 |
| `FileCopyMatchMinutes` | 手元の PC のファイルがクリップボードに入ってから、この分のうちに同じ名前のファイルができたら「持ちこみ」とする | 30 |

- 持ち出し（サーバー → 手元の PC。`direction=Out`）: クリップボードにサーバーのファイル（CF_HDROP）が入ったら、パスごとに大きさ・更新日時・SHA-256（入った時点のもの）を書く（`stage=clipboard`）。手元で貼ったかは分からない（クリップボードのリダイレクトが有効なら、手元で貼れる状態になった、という記録。サーバーの中でのコピーも同じく出る）。フォルダーは `folder=1` で、中は数えない。1 回のコピーで 100 個まで（超えた分は `skipped=too_many` で数だけ）。**`Mode` が `Block` でも止めない**（記録だけ。止めるのは RDP の設定〈クリップボードのリダイレクトを切る〉で管理者）。
- 持ちこみ（手元の PC → サーバー。`direction=In`）: 手元の PC でコピーしたファイルは、サーバーのクリップボードに `FileGroupDescriptorW`（名前・大きさ・日時。中身は貼るときに来る）で現れる。クリップボードの持ち主が `rdpclip` なら持ちこみとし、名前・大きさを書く（`stage=clipboard`・`skipped=virtual`）。持ち主がほかのプロセス（サーバーの zip の中のコピーなど）なら持ち出し（`direction=Out`）として名前・大きさだけ書く。
- 貼ったかを見る: 持ちこみの名前を覚え、見るフォルダー（下のフォルダーも）を FileSystemWatcher で見る。`FileCopyMatchMinutes` のうちに同じ名前（Windows が付けかえた `a (2).txt`・`a - コピー.txt` も）のファイルができたら、書き終わる（大きさがクリップボードの大きさになる。分からなければ 1 秒おきに 2 回同じ）のを待って、場所・大きさ・SHA-256 を書く（`stage=pasted`）。見るフォルダーの外に貼ったものは、`stage=clipboard` の記録（名前・大きさ）だけが残る。
- ドライブのリダイレクト: そのセッションで見えるリダイレクトのドライブ（`\\tsclient\<名前>`）の一覧を、はじめ（なくても「なし」）と変わったとき（1 分ごとに確かめる。つなぎ直しで変わるなど）に書く（`DriveRedirection`）。**中を通るファイルの一つずつは記録しない**（ファイル システムのフィルター ドライバーが要るため）。止めるならグループ ポリシーで（PolicyCheck の P-06 で知らせる）。`\\tsclient\` から見るフォルダーに写したファイルは、名前が持ちこみと合えば `stage=pasted` に残るが、どこから来たかは分からない。
- SHA-256 を計算するときは、ZRGMonitor の QuietRead で開き、最終アクセス日時を変えない。重い処理（SHA-256・書き終わりを待つ）はクリップボードの窓の処理とは別のスレッドで、読むのは 1 つずつ。
- `filecopy.log` の 1 行: `時刻<TAB>FileCopy<TAB>direction=In|Out<TAB>stage=clipboard|pasted<TAB>name=…<TAB>path=…<TAB>size=…<TAB>modified=…<TAB>sha256=…|skipped=…<TAB>source=…`、または `時刻<TAB>DriveRedirection<TAB>drives=\\tsclient\C|\\tsclient\D`。値のタブ・改行・`\` は `\t`・`\r`・`\n`・`\\` にする。`clipboard.log` にも、いままでの `TEXT`・`FILES` に加えて、仮想のファイルの名前を `VFILES` で書く。
- events: `FileCopy<TAB>direction=…<TAB>stage=…<TAB>Session=…<TAB>user=…<TAB>name=…` …、`DriveRedirection<TAB>Session=…<TAB>user=…<TAB>drives=…`。Exment: `event_type: FileCopy`（`direction`・`stage`・`name`・`path`・`size`・`modified`・`sha256` か `hash_skipped`・`is_folder`・`source`・`session_id`・`user_name`・`machine_name`）と `event_type: DriveRedirection`（`drives`・`drive_count`・`session_id`・`user_name`・`machine_name`）。ポーリングごとにまとめて送る。
- ZRGMonitor は利用者の権限で動くので、サービスは `filecopy.log` の読めない行を events・Exment に出さず、ためる数に上限（2000 件）を置く（あふれた数・読めなかった数は events に `FileCopy<TAB>dropped=…<TAB>invalid=…`）。`filecopy.log` そのものには届いたまま残る。
- Exment の側は ExmentZRG（`exment-plugin/`）: `FileCopy`・`DriveRedirection` を zrg_event に記録として残す（要約は向き・段・名前・大きさ・ハッシュの頭、ドライブの数と名前。`ZrgStore::summary`）。
- 実機（RDP で、手元の PC からファイルを貼る・サーバーからコピーする・リダイレクトのドライブを使う）では、まだ確かめていない。

キー入力の記録（`keyboard.log`。Z-04）:

- 1 行に 1 キー（`時刻<TAB>修飾キー+文字`、文字にならないキーは `[VK=n]`）。
- パスワードの欄では文字を残さない。続けて打った文字の数だけを `10:00:00.100<TAB>[パスワードの欄: 7 文字]` の 1 行にする（欄を出たとき・Enter・Tab・終わるときに書く。時刻は打ち始め）。その欄の Backspace・Ctrl+V なども書かない。Enter・Tab は `[Enter]`・`[Tab]` と書く。
- パスワードの欄とみなすもの（`PasswordFieldRules`）: 前面の窓が資格情報のウィンドウ（プロセスが CredentialUIBroker・consent〈UAC〉・LogonUI、窓のクラスが `Credential Dialog Xaml Host`、mstsc で題名が「資格情報」「Windows セキュリティ」など）なら、どの欄でも。フォーカスのある Edit（Win32・WinForms・RichEdit）に ES_PASSWORD があるとき。Edit でない部品（WPF・UWP・ブラウザーなど）は UIA の IsPassword が true のとき。前面の窓が取れないときも、安全のほうに倒して伏せる。
- UIA は記録の側のスレッドで聞く（キーのフックの中で重い処理をすると Windows にフックを外されるため）。フックの中では Win32 で前面の窓とフォーカスを読むだけ。
- 注意: UAC・ログオンの画面は、ふつうはセキュリティで守られたデスクトップに出るので、フックにはキーが来ない（来たときのために表に入れてある）。UIA に IsPassword を出さないアプリ（独自の描画の欄）は見分けられない。クリップボードの記録（貼り付けたパスワード）は Z-04 では変えていない。

Exment の API のトークン（Z-02）:

- `appsettings.json` には平文で置かない。DPAPI（LocalMachine。サービスが SYSTEM で動くため）で守った値を `ExmentApiTokenProtected`（base64）に置き、起動のときに戻して使う。
- 設定のしかた: 管理者の PowerShell で `tools\set-token.ps1`（置いた先が違えば `-ConfigPath D:\ZRG\appsettings.json`）。トークンは画面に出さずに聞かれる。書いたら `Restart-Service ZRGAgent`。
- 前の形の平文の `ExmentApiToken` が残っていたら、起動のときに守って書きかえ、平文を消す（ログには「守りました」とだけ出る）。書きかえるとき JSON のコメントは消える。書けなかったときは警告を出し、平文のまま使う。
- 守った値はその PC でしか戻せない（ほかの PC にコピーした `appsettings.json` は使えない。その PC で set-token.ps1 をやりなおす）。戻せないときはサービスが起動せず、ログに「ExmentApiTokenProtected を戻せません」と出る（値は出さない）。
- LocalMachine なので、その PC の上で `appsettings.json` を読める人は戻せる。`C:\ZRG` は管理者と SYSTEM だけが読めるようにしておく。
- 守り方は DPAPI（LocalMachine。System.Security.Cryptography.ProtectedData）。

