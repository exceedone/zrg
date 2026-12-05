<?php

namespace App\Plugins\ExmentZRG;

/**
 * The rules of the logon check by TOTP (ZRG design notes, Z-12 (b); decided 9: the secret stays
 * in Exment, the PC only passes the 6 digits), without Exment: ZrgTotpStore gathers and saves what this
 * returns. Tested by exment-plugin/tests/LogonTotpTest.php (with the test values of RFC 6238).
 *
 * - TOTP of RFC 6238: HMAC-SHA1, 30 seconds a step, 6 digits, the secret 20 random bytes (RFC 4226).
 * - The drift allowed: one step before and after (WINDOW).
 * - A code is used once: only a step after the last one that passed is taken (RFC 6238 5.2).
 * - The tries: MAX_FAILURES wrong codes in a row lock the user for LOCK_MINUTES (a right code then
 *   does not pass either); a right code clears the count.
 *
 * Never put the secret (or a code) in a log, a record, an answer or an exception.
 */
final class LogonTotp
{
    const STEP_SECONDS = 30;
    const DIGITS = 6;
    const WINDOW = 1;
    const SECRET_BYTES = 20;
    const MAX_FAILURES = 5;
    const LOCK_MINUTES = 15;

    const RESULT_OK = 'ok';
    const RESULT_INVALID = 'invalid';
    const RESULT_LOCKED = 'locked';
    const RESULT_NOT_ENROLLED = 'not_enrolled';
    const RESULT_AMBIGUOUS = 'ambiguous';

    /** a new secret (raw bytes) */
    public static function newSecret(): string
    {
        return random_bytes(self::SECRET_BYTES);
    }

    /**
     * Base32 of RFC 4648 (A-Z, 2-7), without padding: what authenticator apps take.
     */
    public static function base32Encode(string $bytes): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split($bytes) as $c) {
            if ($c === '') {
                continue;
            }
            $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            if ($chunk === '') {
                continue;
            }
            $out .= $alphabet[bindec(str_pad($chunk, 5, '0', STR_PAD_RIGHT))];
        }
        return $out;
    }

    /**
     * Back from base32 (spaces, hyphens and padding are skipped, either case). Null when not base32.
     */
    public static function base32Decode(string $text): ?string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $clean = strtoupper(preg_replace('/[\s\-=]/', '', $text) ?? '');
        if ($clean === '' || preg_match('/[^A-Z2-7]/', $clean)) {
            return null;
        }
        $bits = '';
        foreach (str_split($clean) as $c) {
            $bits .= str_pad(decbin(strpos($alphabet, $c)), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr(bindec($byte));
            }
        }
        return $out;
    }

    /**
     * The time step of a Unix time.
     */
    public static function step(int $unixTime): int
    {
        return intdiv($unixTime, self::STEP_SECONDS);
    }

    /**
     * HOTP of RFC 4226 (HMAC with the algorithm given, dynamic truncation), $digits digits with zeros in front.
     */
    public static function hotp(string $secret, int $counter, int $digits = self::DIGITS, string $algo = 'sha1'): string
    {
        $message = pack('J', $counter); // 8 bytes, big endian
        $hash = hash_hmac($algo, $message, $secret, true);
        $offset = ord($hash[strlen($hash) - 1]) & 0x0f;
        $binary = ((ord($hash[$offset]) & 0x7f) << 24)
            | ((ord($hash[$offset + 1]) & 0xff) << 16)
            | ((ord($hash[$offset + 2]) & 0xff) << 8)
            | (ord($hash[$offset + 3]) & 0xff);
        return str_pad(strval($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    /**
     * TOTP of RFC 6238 at a Unix time.
     */
    public static function totp(string $secret, int $unixTime, int $digits = self::DIGITS, string $algo = 'sha1'): string
    {
        return static::hotp($secret, static::step($unixTime), $digits, $algo);
    }

    /**
     * Whether it has the form of a code: 6 ASCII digits.
     *
     * @param mixed $code
     */
    public static function isCode($code): bool
    {
        return is_string($code) && preg_match('/^[0-9]{6}$/D', $code) === 1;
    }

    /**
     * The step the code is right for: within WINDOW steps of now, and after $lastStep (a code used once
     * is not taken again). Null when none. Compared in constant time.
     */
    public static function matchStep(string $secret, string $code, int $unixTime, ?int $lastStep): ?int
    {
        if (!static::isCode($code)) {
            return null;
        }
        $now = static::step($unixTime);
        $found = null;
        for ($s = $now - self::WINDOW; $s <= $now + self::WINDOW; $s++) {
            if ($lastStep !== null && $s <= $lastStep) {
                continue;
            }
            // check every step (no early return), so the time does not tell which one matched
            if (hash_equals(static::hotp($secret, $s), $code) && $found === null) {
                $found = $s;
            }
        }
        return $found;
    }

    /**
     * One try of a logon check for an enrolled user.
     *
     * @param array{last_step: ?int, failed_count: int, locked_until: ?int} $state
     *   last_step: the step of the last code that passed; failed_count: wrong codes in a row;
     *   locked_until: the Unix time the lock ends (null when not locked)
     * @return array{0: string, 1: array{last_step: ?int, failed_count: int, locked_until: ?int}, 2: bool}
     *   [the result (RESULT_OK, RESULT_INVALID or RESULT_LOCKED), the new state, whether the lock started now]
     */
    public static function attempt(array $state, string $secret, string $code, int $unixTime): array
    {
        $last = isset($state['last_step']) ? intval($state['last_step']) : null;
        $failed = max(0, intval($state['failed_count'] ?? 0));
        $lockedUntil = isset($state['locked_until']) ? intval($state['locked_until']) : null;

        if ($lockedUntil !== null && $unixTime < $lockedUntil) {
            return [self::RESULT_LOCKED, ['last_step' => $last, 'failed_count' => $failed, 'locked_until' => $lockedUntil], false];
        }
        if ($lockedUntil !== null) {
            // the lock is over: a new count
            $failed = 0;
            $lockedUntil = null;
        }

        $step = static::matchStep($secret, $code, $unixTime, $last);
        if ($step !== null) {
            return [self::RESULT_OK, ['last_step' => $step, 'failed_count' => 0, 'locked_until' => null], false];
        }
        $failed++;
        if ($failed >= self::MAX_FAILURES) {
            return [self::RESULT_LOCKED, ['last_step' => $last, 'failed_count' => $failed, 'locked_until' => $unixTime + self::LOCK_MINUTES * 60], true];
        }
        return [self::RESULT_INVALID, ['last_step' => $last, 'failed_count' => $failed, 'locked_until' => null], false];
    }

    /**
     * Whether the Windows account of an Exment user ($account: DOMAIN\user, user or a UPN) is the user of
     * the session ($sessionUser), as ZRG compares (SessionTimeLimiter.SameUser): the same without case;
     * when one has no domain, only the names; a UPN is compared by the name before @; both DOMAIN\user, or
     * both UPNs, must be the same whole.
     */
    public static function sameUser(string $account, string $sessionUser): bool
    {
        $a = trim($account);
        $b = trim($sessionUser);
        if ($a === '' || $b === '') {
            return false;
        }
        if (strcasecmp($a, $b) === 0) {
            return true;
        }
        if (strpos($a, '\\') !== false && strpos($b, '\\') !== false) {
            return false;
        }
        if (static::isUpn($a) && static::isUpn($b)) {
            return false;
        }
        return strcasecmp(static::bareName($a), static::bareName($b)) === 0;
    }

    protected static function isUpn(string $name): bool
    {
        return strpos($name, '\\') === false && strpos($name, '@') > 0;
    }

    protected static function bareName(string $name): string
    {
        if (strpos($name, '\\') !== false) {
            return substr($name, strrpos($name, '\\') + 1);
        }
        if (static::isUpn($name)) {
            return substr($name, 0, strpos($name, '@'));
        }
        return $name;
    }

    /**
     * Which of the Exment users (id => Windows account) is the user of the session: [the result, the id].
     * RESULT_OK with the id when exactly one; RESULT_NOT_ENROLLED when none; RESULT_AMBIGUOUS when two or
     * more (the secret of which one cannot be told: refused, on the safe side).
     *
     * @param array<int|string, mixed> $accounts
     * @return array{0: string, 1: int|string|null}
     */
    public static function findUser(array $accounts, string $sessionUser): array
    {
        $found = [];
        foreach ($accounts as $id => $account) {
            if (is_string($account) && static::sameUser($account, $sessionUser)) {
                $found[] = $id;
            }
        }
        if (count($found) === 0) {
            return [self::RESULT_NOT_ENROLLED, null];
        }
        if (count($found) > 1) {
            return [self::RESULT_AMBIGUOUS, null];
        }
        return [self::RESULT_OK, $found[0]];
    }

    /**
     * Whether this user may register (or remove) their authenticator for the logon check: as the
     * self-approval of "connect now", only after Exment's two-factor login with Exment's own password (so a
     * stolen Exment password alone cannot register an app of the thief), and with a Windows account.
     *
     * @param array{two_factor_on: bool, two_factor_passed: bool, login_provider: bool, has_account: bool} $facts
     * @return array{0: bool, 1: string} [allowed, the reason when not]
     */
    public static function enrollAllowed(array $facts): array
    {
        if (empty($facts['two_factor_on'])) {
            return [false, 'Exment の 2 段階認証が有効になっていません'];
        }
        if (!empty($facts['login_provider'])) {
            return [false, 'SSO・LDAP でログインした人は登録できません（2 段階認証を確認できないため）'];
        }
        if (empty($facts['two_factor_passed'])) {
            return [false, 'このログインは 2 段階認証を通っていません'];
        }
        if (empty($facts['has_account'])) {
            return [false, 'Windows のアカウント（ZRG）が入っていません'];
        }
        return [true, ''];
    }

    /** the minutes a registration started on the page may be finished in (the code typed) */
    const ENROLL_MINUTES = 10;
    /** the wrong codes a registration takes before it is thrown away (start again) */
    const ENROLL_MAX_TRIES = 5;

    /**
     * Whether a registration started on the page (kept in the session: the secret base32, the user, when,
     * the tries) may still be finished by this user now.
     *
     * @param mixed $pending
     */
    public static function pendingUsable($pending, int $userId, int $now): bool
    {
        if (!is_array($pending) || !is_string($pending['secret'] ?? null) || !is_int($pending['at'] ?? null)) {
            return false;
        }
        return intval($pending['user_id'] ?? -1) === $userId
            && $now >= $pending['at'] && $now - $pending['at'] <= self::ENROLL_MINUTES * 60
            && intval($pending['tries'] ?? 0) < self::ENROLL_MAX_TRIES;
    }

    /**
     * The URI authenticator apps read (the QR code): otpauth://totp/<issuer>:<account>?secret=...
     */
    public static function otpauthUri(string $issuer, string $account, string $secretBase32): string
    {
        $label = rawurlencode($issuer) . ':' . rawurlencode($account);
        return 'otpauth://totp/' . $label . '?' . http_build_query([
            'secret' => $secretBase32,
            'issuer' => $issuer,
            'algorithm' => 'SHA1',
            'digits' => self::DIGITS,
            'period' => self::STEP_SECONDS,
        ], '', '&', PHP_QUERY_RFC3986);
    }
}
