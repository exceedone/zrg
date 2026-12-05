<?php

// The rules of the logon check by TOTP (ExmentZRG/LogonTotp.php), without Exment:
//   php exment-plugin/tests/LogonTotpTest.php
// Exits 1 when one fails. The secrets here are the public test values of RFC 4226 / RFC 6238 only.

require __DIR__ . '/../ExmentZRG/LogonTotp.php';
require __DIR__ . '/../ExmentZRG/ZrgStore.php';

use App\Plugins\ExmentZRG\LogonTotp;
use App\Plugins\ExmentZRG\ZrgStore;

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

// the test secrets of RFC 6238 Appendix B (ASCII "1234567890" repeated) and of RFC 4226 Appendix D
$sha1 = '12345678901234567890';
$sha256 = '12345678901234567890123456789012';
$sha512 = '1234567890123456789012345678901234567890123456789012345678901234';

// ---- HOTP: RFC 4226 Appendix D ----
foreach (['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'] as $counter => $expected) {
    check("hotp {$counter}", $expected, LogonTotp::hotp($sha1, $counter));
}

// ---- TOTP: RFC 6238 Appendix B (8 digits) ----
$vectors = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1111111111, '14050471', '67062674', '99943326'],
    [1234567890, '89005924', '91819424', '93441116'],
    [2000000000, '69279037', '90698825', '38618901'],
    [20000000000, '65353130', '77737706', '47863826'],
];
foreach ($vectors as [$t, $s1, $s256, $s512]) {
    check("totp sha1 {$t}", $s1, LogonTotp::totp($sha1, $t, 8, 'sha1'));
    check("totp sha256 {$t}", $s256, LogonTotp::totp($sha256, $t, 8, 'sha256'));
    check("totp sha512 {$t}", $s512, LogonTotp::totp($sha512, $t, 8, 'sha512'));
}
// 6 digits are the last 6 of the 8
check('totp 6 digits', '287082', LogonTotp::totp($sha1, 59));
check('step 59', 1, LogonTotp::step(59));
check('step 60', 2, LogonTotp::step(60));

// ---- base32: RFC 4648 section 10 (without padding) ----
foreach (['' => '', 'f' => 'MY', 'fo' => 'MZXQ', 'foo' => 'MZXW6', 'foob' => 'MZXW6YQ', 'fooba' => 'MZXW6YTB', 'foobar' => 'MZXW6YTBOI'] as $in => $out) {
    check("base32 '{$in}'", $out, LogonTotp::base32Encode(strval($in)));
    if ($out !== '') {
        check("base32 back '{$in}'", strval($in), LogonTotp::base32Decode($out));
    }
}
check('base32 the test secret', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', LogonTotp::base32Encode($sha1));
check('base32 back: spaces, lower case, padding', $sha1, LogonTotp::base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq===='));
check('base32 back: not base32', null, LogonTotp::base32Decode('GEZ1'));
check('base32 back: empty', null, LogonTotp::base32Decode(''));
$random = LogonTotp::newSecret();
check('new secret: 20 bytes', 20, strlen($random));
check('new secret: back', $random, LogonTotp::base32Decode(LogonTotp::base32Encode($random)));
check('new secret: not the same twice', false, $random === LogonTotp::newSecret());

// ---- the form of a code ----
check('code ok', true, LogonTotp::isCode('012345'));
foreach (['12345', '1234567', '12345a', ' 12345', "123456\n", '１２３４５６', '', null, 123456] as $bad) {
    check('code bad: ' . var_export($bad, true), false, LogonTotp::isCode($bad));
}

// ---- the drift: one step before and after ----
$t = 1111111111; // step 37037037
$now = LogonTotp::totp($sha1, $t);
$before = LogonTotp::totp($sha1, $t - 30);
$after = LogonTotp::totp($sha1, $t + 30);
$far = LogonTotp::totp($sha1, $t - 60);
check('match: now', LogonTotp::step($t), LogonTotp::matchStep($sha1, $now, $t, null));
check('match: one step before', LogonTotp::step($t) - 1, LogonTotp::matchStep($sha1, $before, $t, null));
check('match: one step after', LogonTotp::step($t) + 1, LogonTotp::matchStep($sha1, $after, $t, null));
check('match: two steps before', null, LogonTotp::matchStep($sha1, $far, $t, null));
check('match: wrong', null, LogonTotp::matchStep($sha1, $now === '000000' ? '000001' : '000000', $t, null));
check('match: not a code', null, LogonTotp::matchStep($sha1, '12345', $t, null));

// ---- a code is used once ----
check('replay: the same step', null, LogonTotp::matchStep($sha1, $now, $t, LogonTotp::step($t)));
check('replay: an earlier step after a later one passed', null, LogonTotp::matchStep($sha1, $before, $t, LogonTotp::step($t)));
check('replay: a later step', LogonTotp::step($t) + 1, LogonTotp::matchStep($sha1, $after, $t, LogonTotp::step($t)));

// ---- attempt: ok, invalid, the lock ----
$fresh = ['last_step' => null, 'failed_count' => 0, 'locked_until' => null];
[$r, $s, $started] = LogonTotp::attempt($fresh, $sha1, $now, $t);
check('attempt ok', 'ok', $r);
check('attempt ok: last step', LogonTotp::step($t), $s['last_step']);
check('attempt ok: no lock', false, $started);
[$r] = LogonTotp::attempt($s, $sha1, $now, $t + 5);
check('attempt: the same code again', 'invalid', $r);

$state = $fresh;
$wrong = $now === '000000' ? '000001' : '000000';
for ($i = 1; $i <= 4; $i++) {
    [$r, $state, $started] = LogonTotp::attempt($state, $sha1, $wrong, $t);
    check("attempt wrong {$i}", 'invalid', $r);
    check("attempt wrong {$i}: count", $i, $state['failed_count']);
}
[$r, $state, $started] = LogonTotp::attempt($state, $sha1, $wrong, $t);
check('attempt wrong 5: locked', 'locked', $r);
check('attempt wrong 5: lock started', true, $started);
check('attempt wrong 5: until', $t + LogonTotp::LOCK_MINUTES * 60, $state['locked_until']);
[$r, $state2, $started] = LogonTotp::attempt($state, $sha1, LogonTotp::totp($sha1, $t + 60), $t + 60);
check('locked: a right code does not pass', 'locked', $r);
check('locked: not started again', false, $started);
check('locked: the lock is kept', $state['locked_until'], $state2['locked_until']);
$later = $t + LogonTotp::LOCK_MINUTES * 60 + 1;
[$r, $state3] = LogonTotp::attempt($state, $sha1, LogonTotp::totp($sha1, $later), $later);
check('after the lock: a right code passes', 'ok', $r);
check('after the lock: the count is cleared', 0, $state3['failed_count']);
check('after the lock: no lock', null, $state3['locked_until']);
[$r, $state4] = LogonTotp::attempt($state, $sha1, $wrong, $later);
check('after the lock: a new count', 1, $state4['failed_count']);
// a right code clears the count
$some = ['last_step' => null, 'failed_count' => 3, 'locked_until' => null];
[$r, $s5] = LogonTotp::attempt($some, $sha1, $now, $t);
check('ok clears the count', 0, $s5['failed_count']);

// ---- the user of the session ----
foreach ([
    ['CONTOSO\\taro', 'CONTOSO\\taro', true],
    ['contoso\\TARO', 'CONTOSO\\taro', true],
    ['taro', 'CONTOSO\\taro', true],
    ['taro@contoso.example', 'CONTOSO\\taro', true],
    ['OTHER\\taro', 'CONTOSO\\taro', false],
    ['taro@contoso.example', 'taro@other.example', false],
    ['hanako', 'CONTOSO\\taro', false],
    ['', 'CONTOSO\\taro', false],
    ['CONTOSO\\taro', '', false],
] as [$a, $b, $same]) {
    check("same user {$a} / {$b}", $same, LogonTotp::sameUser($a, $b));
}
check('find: one', ['ok', 7], LogonTotp::findUser([3 => 'CONTOSO\\hanako', 7 => 'CONTOSO\\taro'], 'CONTOSO\\taro'));
check('find: none', ['not_enrolled', null], LogonTotp::findUser([3 => 'CONTOSO\\hanako'], 'CONTOSO\\taro'));
check('find: two (refused)', ['ambiguous', null], LogonTotp::findUser([3 => 'taro', 7 => 'CONTOSO\\taro'], 'CONTOSO\\taro'));
check('find: not a string', ['not_enrolled', null], LogonTotp::findUser([3 => null, 4 => ['CONTOSO\\taro']], 'CONTOSO\\taro'));

// ---- who may register ----
$all = ['two_factor_on' => true, 'two_factor_passed' => true, 'login_provider' => false, 'has_account' => true];
check('enroll: all', true, LogonTotp::enrollAllowed($all)[0]);
check('enroll: two-factor off', false, LogonTotp::enrollAllowed(['two_factor_on' => false] + $all)[0]);
check('enroll: not passed', false, LogonTotp::enrollAllowed(['two_factor_passed' => false] + $all)[0]);
check('enroll: SSO / LDAP', false, LogonTotp::enrollAllowed(['login_provider' => true] + $all)[0]);
check('enroll: no Windows account', false, LogonTotp::enrollAllowed(['has_account' => false] + $all)[0]);
check('enroll: nothing known', false, LogonTotp::enrollAllowed([])[0]);

// ---- a registration started on the page ----
$p = ['secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'user_id' => 7, 'at' => 1000, 'tries' => 0];
check('pending: usable', true, LogonTotp::pendingUsable($p, 7, 1000 + 60));
check('pending: another user', false, LogonTotp::pendingUsable($p, 8, 1060));
check('pending: too late', false, LogonTotp::pendingUsable($p, 7, 1000 + LogonTotp::ENROLL_MINUTES * 60 + 1));
check('pending: from the future', false, LogonTotp::pendingUsable($p, 7, 999));
check('pending: too many tries', false, LogonTotp::pendingUsable(['tries' => LogonTotp::ENROLL_MAX_TRIES] + $p, 7, 1060));
check('pending: none', false, LogonTotp::pendingUsable(null, 7, 1060));

// ---- the URI of the QR code ----
check('otpauth', 'otpauth://totp/ZRG:CONTOSO%5Ctaro?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ZRG&algorithm=SHA1&digits=6&period=30',
    LogonTotp::otpauthUri('ZRG', 'CONTOSO\\taro', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'));

// ---- the lines people read (zrg_event.summary) ----
check('summary: failed', 'LogonVerificationFailed Timeout セッションを切った: CONTOSO\taro from 203.0.113.5 (session 3, attempts 0)',
    ZrgStore::summary('LogonVerificationFailed', ['reason' => 'Timeout', 'action' => 'セッションを切った', 'user_name' => 'CONTOSO\taro', 'source_address' => '203.0.113.5', 'session_id' => 3, 'attempts' => 0]));
check('summary: gateway (Z-11)', 'Disconnected UserDisconnected: CORP\user1 from 2001:db8::7 to pc01.corp.example via RDG01 (event 303, 30 s)',
    ZrgStore::summary('GatewayConnection', ['stage' => 'Disconnected', 'reason' => 'UserDisconnected', 'user_name' => 'CORP\user1', 'source_address' => '2001:db8::7',
        'resource' => 'pc01.corp.example', 'machine_name' => 'RDG01', 'gateway_event_id' => 303, 'duration_seconds' => 30]));
check('summary: enrolled', 'LogonTotpEnrolled: taro (CONTOSO\taro)', ZrgStore::summary('LogonTotpEnrolled', ['exment_user' => 'taro', 'user_name' => 'CONTOSO\taro']));

echo ($failed === 0 ? 'OK' : 'FAILED') . " ({$count} checks, {$failed} failed)\n";
exit($failed === 0 ? 0 : 1);
