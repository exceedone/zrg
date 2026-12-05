<?php

// The rules of "connect now" (ExmentZRGConnect/ConnectNow.php), without Exment:
//   php exment-plugin/tests/ConnectNowTest.php
// Exits 1 when one fails.

require __DIR__ . '/../ExmentZRGConnect/ConnectNow.php';

use App\Plugins\ExmentZRGConnect\ConnectNow;

$failed = 0;
$count = 0;

function check(string $name, $expected, $actual): void
{
    global $failed, $count;
    $count++;
    if ($expected !== $actual) {
        $failed++;
        echo "FAIL {$name}\n  expected: " . var_export($expected, true) . "\n  actual:   " . var_export($actual, true) . "\n";
    }
}

// ---- self-approval: only all four ----
$all = ['two_factor_on' => true, 'two_factor_passed' => true, 'login_provider' => false, 'in_role_group' => true];
check('self: all', true, ConnectNow::selfApproval($all)[0]);
check('self: two-factor off', false, ConnectNow::selfApproval(['two_factor_on' => false] + $all)[0]);
check('self: not passed', false, ConnectNow::selfApproval(['two_factor_passed' => false] + $all)[0]);
check('self: SSO / LDAP', false, ConnectNow::selfApproval(['login_provider' => true] + $all)[0]);
check('self: not in the group', false, ConnectNow::selfApproval(['in_role_group' => false] + $all)[0]);
check('self: nothing known', false, ConnectNow::selfApproval([])[0]);
check('self: a reason when not', true, ConnectNow::selfApproval([])[1] !== '');

// ---- settings ----
check('settings: defaults', ['self_role_group' => 'zrg_self_connect', 'default_hours' => 2, 'max_hours' => 8, 'start_minutes' => 15], ConnectNow::settings([]));
check('settings: given', ['self_role_group' => 'ops', 'default_hours' => 1, 'max_hours' => 4, 'start_minutes' => 30],
    ConnectNow::settings(['self_role_group' => ' ops ', 'default_hours' => '1', 'max_hours' => 4, 'start_minutes' => '30']));
check('settings: too many hours', 8, ConnectNow::settings(['max_hours' => '100'])['max_hours']);
check('settings: default above the most', 1, ConnectNow::settings(['max_hours' => '1'])['default_hours']);
check('settings: start 0', 15, ConnectNow::settings(['start_minutes' => '0'])['start_minutes']);
check('settings: start too long', 15, ConnectNow::settings(['start_minutes' => '600'])['start_minutes']);
check('settings: not a number', 8, ConnectNow::settings(['max_hours' => '8h'])['max_hours']);

// ---- hours ----
check('hours: 2', 2, ConnectNow::hours('2', 8));
check('hours: 8', 8, ConnectNow::hours(8, 8));
check('hours: 9', null, ConnectNow::hours('9', 8));
check('hours: 0', null, ConnectNow::hours('0', 8));
check('hours: -1', null, ConnectNow::hours('-1', 8));
check('hours: 1.5', null, ConnectNow::hours('1.5', 8));
check('hours: array', null, ConnectNow::hours(['2'], 8));

// ---- Windows account ----
foreach (['CONTOSO\\taro', 'taro', 'taro@contoso.example', 'AzureAD\\TaroYamada', ' CONTOSO\\taro '] as $ok) {
    check("account ok: {$ok}", trim($ok), ConnectNow::windowsAccount($ok));
}
foreach (['', '   ', 'CONTOSO\\', '\\taro', 'A\\B\\c', 'taro"x', 'a;b', 'a/b', 'a:b', 'CONTOSO\\taro@x', '@contoso', 'taro@', 'a@b@c', "ta\nro", null, 1] as $bad) {
    check('account bad: ' . var_export($bad, true), null, ConnectNow::windowsAccount($bad));
}

// ---- address ----
check('ip v4', '203.0.113.5', ConnectNow::address('203.0.113.5'));
check('ip v6', '2001:db8::5', ConnectNow::address('2001:db8::5'));
check('ip bad', null, ConnectNow::address('203.0.113.5, 10.0.0.1'));
check('ip any', null, ConnectNow::address('any'));
check('ip null', null, ConnectNow::address(null));

// ---- machine: only one ZRG knows ----
$known = ['PC-01', 'pc-02', ''];
check('machine: same', 'PC-01', ConnectNow::machine('PC-01', $known));
check('machine: case', 'pc-02', ConnectNow::machine('PC-02', $known));
check('machine: unknown', null, ConnectNow::machine('PC-09', $known));
check('machine: empty (all PCs)', null, ConnectNow::machine('', $known));
check('machine: array', null, ConnectNow::machine(['PC-01'], $known));

// ---- reason ----
check('reason: cut', 200, mb_strlen(ConnectNow::reason(str_repeat('あ', 300))));
check('reason: control', 'ab', ConnectNow::reason("a\x07b"));
check('reason: not a string', '', ConnectNow::reason(['x']));

// ---- the row ----
$now = new DateTimeImmutable('2026-12-01 10:00:00', new DateTimeZone('Asia/Tokyo'));
$in = ['machine' => 'PC-01', 'account' => 'CONTOSO\\taro', 'address' => '203.0.113.5', 'hours' => 2, 'reason' => '障害の調査', 'self' => true, 'start_minutes' => 15];
check('row: self-approved', [
    'machine_name' => 'PC-01',
    'user_name' => 'CONTOSO\\taro',
    'remote_address' => '203.0.113.5',
    'action' => 'allow',
    'status' => 'approved',
    'valid_from' => '2026-12-01 10:00:00',
    'start_by' => '2026-12-01 10:15:00',
    'expires_at' => '2026-12-01 12:00:00',
    'reason' => 'いまつなぐ（自己承認・2 段階認証）: 障害の調査',
], ConnectNow::approvalRow($in, $now));
$asked = ConnectNow::approvalRow(['self' => false, 'reason' => ''] + $in, $now);
check('row: asked: requested', 'requested', $asked['status']);
check('row: asked: no start', null, $asked['start_by']);
check('row: asked: not valid yet', null, $asked['valid_from']);
check('row: asked: ends hours from now', '2026-12-01 12:00:00', $asked['expires_at']);
check('row: asked: reason', 'いまつなぐ（申請）', $asked['reason']);

echo ($failed === 0 ? 'OK' : 'FAILED') . " ({$count} checks, {$failed} failed)\n";
exit($failed === 0 ? 0 : 1);
