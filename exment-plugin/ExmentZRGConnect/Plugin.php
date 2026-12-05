<?php

namespace App\Plugins\ExmentZRGConnect;

use App\Plugins\ExmentZRG\LogonTotp;
use App\Plugins\ExmentZRG\ZrgTotpStore;
use Exceedone\Exment\Model\CustomColumn;
use Exceedone\Exment\Model\CustomTable;
use Exceedone\Exment\Model\CustomValue;
use Exceedone\Exment\Model\Define;
use Exceedone\Exment\Model\Plugin as ExmentPlugin;
use Exceedone\Exment\Model\System;
use Exceedone\Exment\Services\Plugin\PluginPageBase;

/**
 * "Connect now" (ZRG design notes, Z-12 (a)): the page where a person opens RDP of a PC for
 * the IP they are at now (https://<site>/admin/plugins/exment_zrg_connect).
 *
 * - GET  (index): the PC, the hours, the reason; the IP Exment sees and the Windows account of the user.
 * - POST connect: makes a row of zrg_approval (ExmentZRG). A person who passed Exment's two-factor
 *   login with Exment's own password and is in the role group (zrg_self_connect) gets it approved at
 *   once, with a start limit (start_by, 15 minutes) and an end (expires_at, 2 hours); everybody else
 *   asks for it (requested), for the approvers' usual workflow (Z-07). See ConnectNow for the rules.
 *
 * - The logon check (Z-12 (b)): POST totp/start, totp/confirm, totp/remove register (or remove) the
 *   authenticator app whose 6 digits ZRG asks for after an RDP logon. Only after Exment's two-factor
 *   login with Exment's own password (LogonTotp::enrollAllowed). The secret is shown to the user once
 *   (the QR code), kept in the session (encrypted) until the user types a right code, then saved by
 *   ExmentZRG (ZrgTotpStore, encrypted). The rules and the check are ExmentZRG's (LogonTotp).
 *
 * The tables (zrg_machine, zrg_approval, zrg_event, zrg_totp) and the user column zrg_windows_account are
 * made by ExmentZRG (POST zrg/setup). This page only reads them and adds rows.
 */
class Plugin extends PluginPageBase
{
    /** the uuid of ExmentZRG (its classes LogonTotp and ZrgTotpStore are used for the logon check) */
    const ZRG_UUID = '044f3dc0-2ed7-4019-82dc-abe4ef9c8f19';

    /** the key of the session that keeps a registration started (the secret encrypted) */
    const SESSION_PENDING = 'zrg_totp_pending';

    // @phpstan-ignore-next-line
    protected $useCustomOption = true;

    /**
     * @param mixed $form
     * @return void
     */
    public function setCustomOptionForm(&$form)
    {
        $form->text('self_role_group', '自分で承認してよい人の役割グループ（役割グループの名前）')
            ->default(ConnectNow::SELF_ROLE_GROUP)
            ->help('この役割グループの人で、Exment の 2 段階認証を通った人（Exment のパスワードでログインした人）は、ワークフローを通さずに承認済みになります。ほかの人は申請になります。');
        $form->number('default_hours', '使える時間の既定（時間）')->default(ConnectNow::DEFAULT_HOURS);
        $form->number('max_hours', '使える時間の最長（時間。1〜' . ConnectNow::HOURS_LIMIT . '）')->default(ConnectNow::MAX_HOURS);
        $form->number('start_minutes', '開始期限（分。1〜' . ConnectNow::START_MINUTES_LIMIT . '。この時間のうちにログオンがなければ ZRG が閉じます）')->default(ConnectNow::START_MINUTES);
    }

    /**
     * @return mixed
     */
    public function index()
    {
        if (!static::ready()) {
            return $this->box('ZRG の表がまだありません。ExmentZRG をインストールし、<code>POST …/zrg/setup</code> で表を作成してください。');
        }
        return $this->connectBox() . $this->totpBox();
    }

    /**
     * The box of "connect now".
     */
    protected function connectBox(): string
    {
        $settings = $this->settings();
        $base = \Exment::user()->base_user;
        $account = ConnectNow::windowsAccount($base->getValue(ConnectNow::USER_COLUMN));
        $address = ConnectNow::address(request()->ip());
        [$self, $why] = ConnectNow::selfApproval($this->facts($settings));
        $machines = static::machines();

        $h = fn ($v) => htmlspecialchars(strval($v), ENT_QUOTES, 'UTF-8');
        $rows = [];
        $rows[] = '<tr><th>いまの IP（Exment が見た接続元）</th><td>' . ($address !== null ? $h($address) : '<span class="red">読めません</span>') . '</td></tr>';
        $rows[] = '<tr><th>Windows のアカウント</th><td>' . ($account !== null ? $h($account) : '<span class="red">ありません（管理者に、ユーザーの「' . $h(ConnectNow::USER_COLUMN) . '」に追加してもらってください）</span>') . '</td></tr>';
        $rows[] = '<tr><th>承認</th><td>' . ($self
            ? 'すぐ承認されます（自分で承認。開始期限 ' . $h($settings['start_minutes']) . ' 分）'
            : '申請になります（承認者が承認するまで使えません）。理由: ' . $h($why)) . '</td></tr>';

        if ($account === null || $address === null || count($machines) === 0) {
            $note = count($machines) === 0 ? '<p>ZRG の PC がまだありません（ZRG のサービスが記録を送ると、PC が入ります）。</p>' : '';
            return $this->box('<table class="table">' . implode('', $rows) . '</table>' . $note);
        }

        $options = implode('', array_map(fn ($m) => '<option value="' . $h($m) . '">' . $h($m) . '</option>', $machines));
        $hours = '';
        for ($i = 1; $i <= $settings['max_hours']; $i++) {
            $hours .= '<option value="' . $i . '"' . ($i === $settings['default_hours'] ? ' selected' : '') . '>' . $i . ' 時間</option>';
        }
        $form = '<form method="post" action="' . $h(admin_url($this->getRouteUri('connect'))) . '">'
            . '<input type="hidden" name="_token" value="' . $h(csrf_token()) . '">'
            . '<div class="form-group"><label>PC</label><select name="machine" class="form-control" required>' . $options . '</select></div>'
            . '<div class="form-group"><label>使う時間</label><select name="hours" class="form-control">' . $hours . '</select></div>'
            . '<div class="form-group"><label>理由（' . ConnectNow::REASON_MAX . ' 字まで）</label><input type="text" name="reason" maxlength="' . ConnectNow::REASON_MAX . '" class="form-control"></div>'
            . '<button type="submit" class="btn btn-primary">' . ($self ? 'いまつなぐ' : '申請する') . '</button>'
            . '</form>';
        return $this->box('<table class="table">' . implode('', $rows) . '</table>' . $form);
    }

    /**
     * @return mixed
     */
    public function connect()
    {
        $back = redirect(admin_url($this->getRouteUri()));
        if (!static::ready()) {
            admin_toastr('ZRG の表がまだありません', 'error');
            return $back;
        }
        $settings = $this->settings();
        $user = \Exment::user();
        $account = ConnectNow::windowsAccount($user->base_user->getValue(ConnectNow::USER_COLUMN));
        $address = ConnectNow::address(request()->ip());
        $machine = ConnectNow::machine(request()->input('machine'), static::machines());
        $hours = ConnectNow::hours(request()->input('hours'), $settings['max_hours']);
        if ($account === null || $address === null || $machine === null || $hours === null) {
            admin_toastr('PC・時間・Windows のアカウント・IP のどれかが正しくありません', 'error');
            return $back;
        }
        // the facts again (not from the form): whether this session may approve itself
        [$self] = ConnectNow::selfApproval($this->facts($settings));

        $row = ConnectNow::approvalRow([
            'machine' => $machine,
            'account' => $account,
            'address' => $address,
            'hours' => $hours,
            'reason' => ConnectNow::reason(request()->input('reason')),
            'self' => $self,
            'start_minutes' => $settings['start_minutes'],
        ], new \DateTimeImmutable('now', new \DateTimeZone(strval(config('app.timezone')))));

        \DB::transaction(function () use ($row) {
            $approval = CustomTable::getEloquent('zrg_approval')->getValueModel();
            $approval->setValue($row);
            $approval->save();

            // the record (zrg_event; not editable from the pages)
            $event = CustomTable::getEloquent('zrg_event')->getValueModel();
            $payload = $row + ['event_type' => 'ConnectNow', 'approval_id' => $approval->id, 'exment_user' => strval(\Exment::user()->base_user->getValue('user_code') ?? '')];
            $event->setValue([
                'machine_name' => $row['machine_name'],
                'event_type' => 'ConnectNow',
                'occurred_at' => date('Y-m-d H:i:s'),
                'user_name' => $row['user_name'],
                'source_address' => $row['remote_address'],
                'reason' => $row['status'] === 'approved' ? 'SelfApproved' : 'Requested',
                'action' => $row['status'],
                'summary' => trim("{$row['status']}: {$row['user_name']} from {$row['remote_address']} to {$row['machine_name']} (start by {$row['start_by']}, until {$row['expires_at']})"),
                'payload' => json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'unknown_type' => '0',
            ]);
            $event->save();
        });

        admin_toastr($self
            ? "承認しました: {$machine} に {$address} から {$row['expires_at']} まで（{$row['start_by']} までにログオンしてください）"
            : "申請しました: {$machine} に {$address} から（承認者が承認するまで使えません）", 'success');
        return $back;
    }

    /**
     * The box of the logon check (Z-12 (b)): whether an authenticator app is registered; register, finish
     * (the QR code and the code), register again, remove.
     */
    protected function totpBox(): string
    {
        $h = fn ($v) => htmlspecialchars(strval($v), ENT_QUOTES, 'UTF-8');
        $title = '<h4>ログオンの確認（認証アプリ）</h4>'
            . '<p>ZRG の PC に RDP でログオンしたあと、認証アプリの 6 桁の入力を求められることがあります（PC の管理者が決めたとき）。その認証アプリをここで登録します。Exment のログインの 2 段階認証とは別の登録です。</p>';
        if (!static::loadZrg()) {
            return $this->box($title . '<p class="red">ExmentZRG が最新ではありません（ログオンの確認の表がありません）。管理者が ExmentZRG を更新し、<code>POST …/zrg/setup</code> をしてください。</p>');
        }
        $base = \Exment::user()->base_user;
        $userId = intval($base->id);
        [$allowed, $why] = LogonTotp::enrollAllowed($this->totpFacts());
        $enrolled = ZrgTotpStore::enrolled($userId);
        $rows = '<table class="table"><tr><th>登録</th><td>' . ($enrolled ? '登録してあります' : 'まだ登録していません') . '</td></tr></table>';
        if (!$allowed) {
            return $this->box($title . $rows . '<p>登録・取り消しはできません。理由: ' . $h($why) . '</p>');
        }
        $token = '<input type="hidden" name="_token" value="' . $h(csrf_token()) . '">';
        $pending = $this->pendingSecret($userId);
        if ($pending !== null) {
            $account = strval(ConnectNow::windowsAccount($base->getValue(ConnectNow::USER_COLUMN)));
            $uri = LogonTotp::otpauthUri('ZRG', $account, $pending);
            $qr = static::qrImage($uri);
            $html = '<p>認証アプリで次の QR コードを読むか、キーを手動で入力してください（この画面はほかの人に見せないでください。' . LogonTotp::ENROLL_MINUTES . ' 分のうちに、下に 6 桁を入力して完了してください）。</p>'
                . ($qr !== null ? '<p>' . $qr . '</p>' : '')
                . '<p>鍵: <code>' . $h(trim(chunk_split($pending, 4, ' '))) . '</code></p>'
                . '<form method="post" action="' . $h(admin_url($this->getRouteUri('totp/confirm'))) . '">' . $token
                . '<div class="form-group"><label>認証アプリの 6 桁</label><input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" class="form-control" required></div>'
                . '<button type="submit" class="btn btn-primary">登録を終える</button></form>';
            return $this->box($title . $rows . $html);
        }
        $html = '<form method="post" action="' . $h(admin_url($this->getRouteUri('totp/start'))) . '" style="display:inline">' . $token
            . '<button type="submit" class="btn btn-primary">' . ($enrolled ? '登録しなおす（前の登録は使えなくなります）' : '登録する') . '</button></form> ';
        if ($enrolled) {
            $html .= '<form method="post" action="' . $h(admin_url($this->getRouteUri('totp/remove'))) . '" style="display:inline">' . $token
                . '<button type="submit" class="btn btn-default">登録を取り消す</button></form>';
        }
        return $this->box($title . $rows . $html);
    }

    /**
     * POST totp/start: a new secret, kept (encrypted) in the session until a right code is typed.
     *
     * @return mixed
     */
    public function totpStart()
    {
        $back = redirect(admin_url($this->getRouteUri()));
        if (!static::loadZrg() || !LogonTotp::enrollAllowed($this->totpFacts())[0]) {
            admin_toastr('いまは登録できません', 'error');
            return $back;
        }
        session()->put(self::SESSION_PENDING, encrypt(json_encode([
            'secret' => LogonTotp::base32Encode(LogonTotp::newSecret()),
            'user_id' => intval(\Exment::user()->base_user->id),
            'at' => time(),
            'tries' => 0,
        ])));
        return $back;
    }

    /**
     * POST totp/confirm: the code typed shows the app has the secret; then ExmentZRG saves it.
     *
     * @return mixed
     */
    public function totpConfirm()
    {
        $back = redirect(admin_url($this->getRouteUri()));
        if (!static::loadZrg() || !LogonTotp::enrollAllowed($this->totpFacts())[0]) {
            admin_toastr('いまは登録できません', 'error');
            return $back;
        }
        $base = \Exment::user()->base_user;
        $userId = intval($base->id);
        $pending = $this->pendingState();
        if (!LogonTotp::pendingUsable($pending, $userId, time())) {
            session()->forget(self::SESSION_PENDING);
            admin_toastr('登録の時間が過ぎたか、試行回数が上限に達しました。最初からやり直してください', 'error');
            return $back;
        }
        $secret = LogonTotp::base32Decode($pending['secret']);
        $code = request()->input('code');
        $step = $secret !== null && is_string($code) ? LogonTotp::matchStep($secret, trim($code), time(), null) : null;
        if ($step === null) {
            $pending['tries'] = intval($pending['tries'] ?? 0) + 1;
            session()->put(self::SESSION_PENDING, encrypt(json_encode($pending)));
            admin_toastr('6 桁が違います（時刻がずれていないかも確認してください）', 'error');
            return $back;
        }
        $account = strval(ConnectNow::windowsAccount($base->getValue(ConnectNow::USER_COLUMN)));
        ZrgTotpStore::enroll($userId, strval($base->getValue('user_code') ?? ''), $account, $secret, $step);
        session()->forget(self::SESSION_PENDING);
        admin_toastr('ログオンの確認の認証アプリを登録しました', 'success');
        return $back;
    }

    /**
     * POST totp/remove.
     *
     * @return mixed
     */
    public function totpRemove()
    {
        $back = redirect(admin_url($this->getRouteUri()));
        if (!static::loadZrg() || !LogonTotp::enrollAllowed($this->totpFacts())[0]) {
            admin_toastr('いまは取り消せません', 'error');
            return $back;
        }
        $base = \Exment::user()->base_user;
        $account = strval(ConnectNow::windowsAccount($base->getValue(ConnectNow::USER_COLUMN)));
        $removed = ZrgTotpStore::remove(intval($base->id), strval($base->getValue('user_code') ?? ''), $account);
        session()->forget(self::SESSION_PENDING);
        admin_toastr($removed ? '登録を取り消しました' : '登録はありませんでした', $removed ? 'success' : 'info');
        return $back;
    }

    /**
     * The registration started in this session, or null.
     *
     * @return array<string, mixed>|null
     */
    protected function pendingState(): ?array
    {
        $value = session(self::SESSION_PENDING);
        if (!is_string($value)) {
            return null;
        }
        try {
            $data = json_decode(strval(decrypt($value)), true);
        } catch (\Throwable $e) {
            return null;
        }
        return is_array($data) ? $data : null;
    }

    /**
     * The secret (base32) of the registration started, when it may still be finished.
     */
    protected function pendingSecret(int $userId): ?string
    {
        $pending = $this->pendingState();
        return LogonTotp::pendingUsable($pending, $userId, time()) ? strval($pending['secret']) : null;
    }

    /**
     * @return array{two_factor_on: bool, two_factor_passed: bool, login_provider: bool, has_account: bool}
     */
    protected function totpFacts(): array
    {
        $user = \Exment::user();
        return [
            'two_factor_on' => boolval(config('exment.login_use_2factor', false)) && boolval(System::login_use_2factor()),
            'two_factor_passed' => boolval(session(Define::SYSTEM_KEY_SESSION_AUTH_2FACTOR)),
            'login_provider' => $user->isLoginProvider(),
            'has_account' => ConnectNow::windowsAccount($user->base_user->getValue(ConnectNow::USER_COLUMN)) !== null,
        ];
    }

    /**
     * Load the classes of ExmentZRG (LogonTotp, ZrgTotpStore): Exment reads a plugin's folder only when
     * that plugin is called. False when ExmentZRG is not there or too old (no zrg_totp).
     */
    protected static function loadZrg(): bool
    {
        if (!class_exists(ZrgTotpStore::class, false)) {
            $plugin = ExmentPlugin::getPluginByUUID(self::ZRG_UUID);
            if (!$plugin) {
                return false;
            }
            try {
                $plugin->requirePlugin();
            } catch (\Throwable $e) {
                return false;
            }
        }
        return class_exists(ZrgTotpStore::class) && class_exists(LogonTotp::class) && CustomTable::getEloquent(ZrgTotpStore::TABLE) !== null;
    }

    /**
     * The QR code of the URI as an image (SVG), or null when it cannot be made (the key is shown anyway).
     */
    protected static function qrImage(string $uri): ?string
    {
        try {
            if (!class_exists(\SimpleSoftwareIO\QrCode\Facades\QrCode::class)) {
                return null;
            }
            $svg = strval(\SimpleSoftwareIO\QrCode\Facades\QrCode::format('svg')->size(200)->generate($uri));
            return '<img alt="QR" width="200" height="200" src="data:image/svg+xml;base64,' . base64_encode($svg) . '">';
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @param array{self_role_group: string} $settings
     * @return array{two_factor_on: bool, two_factor_passed: bool, login_provider: bool, in_role_group: bool}
     */
    protected function facts(array $settings): array
    {
        $user = \Exment::user();
        $name = $settings['self_role_group'];
        return [
            'two_factor_on' => boolval(config('exment.login_use_2factor', false)) && boolval(System::login_use_2factor()),
            'two_factor_passed' => boolval(session(Define::SYSTEM_KEY_SESSION_AUTH_2FACTOR)),
            'login_provider' => $user->isLoginProvider(),
            'in_role_group' => $user->base_user->belong_role_groups_all()->contains(fn ($g) => $g->role_group_name === $name),
        ];
    }

    /**
     * @return array{self_role_group: string, default_hours: int, max_hours: int, start_minutes: int}
     */
    protected function settings(): array
    {
        $options = [];
        foreach (['self_role_group', 'default_hours', 'max_hours', 'start_minutes'] as $key) {
            $options[$key] = $this->plugin->getCustomOption($key);
        }
        return ConnectNow::settings($options);
    }

    /**
     * The tables and the user column ExmentZRG makes.
     */
    protected static function ready(): bool
    {
        foreach (['zrg_machine', 'zrg_approval', 'zrg_event'] as $name) {
            if (!CustomTable::getEloquent($name)) {
                return false;
            }
        }
        return CustomColumn::getEloquent('start_by', 'zrg_approval') !== null
            && CustomColumn::getEloquent(ConnectNow::USER_COLUMN, 'user') !== null;
    }

    /**
     * The names of the PCs ZRG knows.
     *
     * @return array<int, string>
     */
    protected static function machines(): array
    {
        $names = [];
        foreach (CustomTable::getEloquent('zrg_machine')->getValueModel()->query()->get() as $row) {
            /** @var CustomValue $row */
            $name = trim(strval($row->getValue('machine_name') ?? ''));
            if ($name !== '') {
                $names[] = $name;
            }
        }
        sort($names, SORT_NATURAL | SORT_FLAG_CASE);
        return array_values(array_unique($names));
    }

    protected function box(string $html): string
    {
        return '<div class="box"><div class="box-body">' . $html . '</div></div>';
    }
}
