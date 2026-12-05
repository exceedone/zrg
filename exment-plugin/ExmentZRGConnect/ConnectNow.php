<?php

namespace App\Plugins\ExmentZRGConnect;

/**
 * The rules of "connect now" (ZRG design notes, Z-12 (a)), without Exment: the page (Plugin)
 * gathers the facts and saves what this returns. Tested by exment-plugin/tests/ConnectNowTest.php.
 *
 * When in doubt, this refuses (the safe side): a self-approval only for a user who passed Exment's
 * two-factor login with Exment's own password (not SSO / LDAP), and is in the role group; a Windows
 * account and an IP that can be read; a PC that ZRG knows; hours within the most.
 */
final class ConnectNow
{
    /** the role group (role_group_name) of the people who may open RDP for themselves */
    const SELF_ROLE_GROUP = 'zrg_self_connect';
    /** the hours a connection may be used, by default */
    const DEFAULT_HOURS = 2;
    /** the most hours (the administrator may lower or raise it, up to HOURS_LIMIT) */
    const MAX_HOURS = 8;
    const HOURS_LIMIT = 24;
    /** the minutes to log on: ZRG closes the IP when nobody logged on from it by then */
    const START_MINUTES = 15;
    const START_MINUTES_LIMIT = 60;

    /** the column of the user table that holds the Windows account (DOMAIN\user, user or a UPN) */
    const USER_COLUMN = 'zrg_windows_account';

    /** the most characters of a reason */
    const REASON_MAX = 200;

    /**
     * The settings of the page (the plugin's options), read on the safe side: what cannot be read is
     * the default; the most hours are at least 1 and at most HOURS_LIMIT; the default hours are at
     * most the most hours.
     *
     * @param array<string, mixed> $options
     * @return array{self_role_group: string, default_hours: int, max_hours: int, start_minutes: int}
     */
    public static function settings(array $options): array
    {
        $group = trim(strval($options['self_role_group'] ?? ''));
        $max = static::integer($options['max_hours'] ?? null, 1, static::HOURS_LIMIT) ?? static::MAX_HOURS;
        $default = static::integer($options['default_hours'] ?? null, 1, $max) ?? min(static::DEFAULT_HOURS, $max);
        $start = static::integer($options['start_minutes'] ?? null, 1, static::START_MINUTES_LIMIT) ?? static::START_MINUTES;
        return [
            'self_role_group' => $group !== '' ? $group : static::SELF_ROLE_GROUP,
            'default_hours' => $default,
            'max_hours' => $max,
            'start_minutes' => $start,
        ];
    }

    /**
     * Whether this user may approve their own "connect now", and why not.
     *
     * @param array{two_factor_on: bool, two_factor_passed: bool, login_provider: bool, in_role_group: bool} $facts
     *   two_factor_on: Exment's two-factor login is on (.env and the system setting);
     *   two_factor_passed: this session passed it; login_provider: the user logged on through SSO or LDAP
     *   (two-factor is not checked for SSO, and not confirmed for LDAP); in_role_group: the user is in the role group
     * @return array{0: bool, 1: string} [allowed, the reason when not]
     */
    public static function selfApproval(array $facts): array
    {
        if (empty($facts['two_factor_on'])) {
            return [false, 'Exment の 2 段階認証が有効になっていません'];
        }
        if (!empty($facts['login_provider'])) {
            return [false, 'SSO・LDAP でログインした人は自分で承認できません（2 段階認証を確認できないため）'];
        }
        if (empty($facts['two_factor_passed'])) {
            return [false, 'このログインは 2 段階認証を通っていません'];
        }
        if (empty($facts['in_role_group'])) {
            return [false, '自分で開けてよい人の役割グループに入っていません'];
        }
        return [true, ''];
    }

    /**
     * The Windows account of the user table, or null when there is none or it cannot be one:
     * DOMAIN\user, user, or user@domain (a UPN). Not the characters Windows does not allow in an account
     * (" / [ ] : ; | = , + * ? < >), no spaces at the ends, no control characters.
     *
     * @param mixed $value
     */
    public static function windowsAccount($value): ?string
    {
        if (!is_string($value)) {
            return null;
        }
        $v = trim($value);
        if ($v === '' || mb_strlen($v) > 256) {
            return null;
        }
        if (preg_match('/[\x00-\x1F\x7F"\/\[\]:;|=,+*?<>]/u', $v)) {
            return null;
        }
        $parts = explode('\\', $v);
        if (count($parts) > 2 || in_array('', $parts, true)) {
            return null;
        }
        $user = end($parts);
        if (substr_count($user, '@') > 1 || ($user !== '' && ($user[0] === '@' || substr($user, -1) === '@'))) {
            return null;
        }
        if (count($parts) === 2 && strpos($user, '@') !== false) {
            return null; // DOMAIN\user@domain
        }
        return $v;
    }

    /**
     * The address Exment saw (request()->ip()), or null when it is not an IP.
     *
     * @param mixed $ip
     */
    public static function address($ip): ?string
    {
        if (!is_string($ip)) {
            return null;
        }
        $v = trim($ip);
        return filter_var($v, FILTER_VALIDATE_IP) !== false ? $v : null;
    }

    /**
     * The hours asked for, or null when not a whole number from 1 to the most.
     *
     * @param mixed $value
     */
    public static function hours($value, int $max): ?int
    {
        return static::integer($value, 1, $max);
    }

    /**
     * The PC asked for, when it is one of the PCs ZRG knows (zrg_machine). Compared without case, as
     * ZRG does; the name as it is in zrg_machine. Null when not known (not "all the PCs": a
     * connect-now is for one PC).
     *
     * @param mixed $value
     * @param array<int, string> $known
     */
    public static function machine($value, array $known): ?string
    {
        if (!is_string($value) || trim($value) === '') {
            return null;
        }
        foreach ($known as $name) {
            if (strcasecmp(trim($name), trim($value)) === 0 && trim($name) !== '') {
                return trim($name);
            }
        }
        return null;
    }

    /**
     * The reason, cut to REASON_MAX characters, without control characters but new lines.
     *
     * @param mixed $value
     */
    public static function reason($value): string
    {
        if (!is_string($value)) {
            return '';
        }
        $v = preg_replace('/[\x00-\x09\x0B-\x1F\x7F]/u', '', trim($value)) ?? '';
        return mb_substr($v, 0, static::REASON_MAX);
    }

    /**
     * The row of zrg_approval for a connect-now.
     *
     * - self-approved: approved now; valid from now; ZRG closes the IP when nobody logs on from it
     *   by start_by (now + start minutes); it ends at expires_at (now + hours).
     * - otherwise: asked for (requested), for the approvers' usual workflow (Z-07). expires_at is
     *   still now + hours (an approval that comes late is shorter, not longer); no start_by (the
     *   approver may set one).
     *
     * @param array{machine: string, account: string, address: string, hours: int, reason: string, self: bool, start_minutes: int} $in
     * @param \DateTimeImmutable $now in the time zone of the site
     * @return array<string, string|null>
     */
    public static function approvalRow(array $in, \DateTimeImmutable $now): array
    {
        $format = 'Y-m-d H:i:s';
        $expires = $now->modify('+' . intval($in['hours']) . ' hours');
        $why = $in['self'] ? 'いまつなぐ（自己承認・2 段階認証）' : 'いまつなぐ（申請）';
        if ($in['reason'] !== '') {
            $why .= ': ' . $in['reason'];
        }
        return [
            'machine_name' => $in['machine'],
            'user_name' => $in['account'],
            'remote_address' => $in['address'],
            'action' => 'allow',
            'status' => $in['self'] ? 'approved' : 'requested',
            'valid_from' => $in['self'] ? $now->format($format) : null,
            'start_by' => $in['self'] ? $now->modify('+' . intval($in['start_minutes']) . ' minutes')->format($format) : null,
            'expires_at' => $expires->format($format),
            'reason' => $why,
        ];
    }

    /**
     * @param mixed $value
     */
    protected static function integer($value, int $min, int $max): ?int
    {
        if (is_int($value)) {
            $n = $value;
        } elseif (is_string($value) && preg_match('/^\s*\d{1,4}\s*$/', $value)) {
            $n = intval(trim($value));
        } else {
            return null;
        }
        return $n >= $min && $n <= $max ? $n : null;
    }
}
