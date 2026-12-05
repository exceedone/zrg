<?php

namespace App\Plugins\ExmentZRG;

use Carbon\Carbon;
use Exceedone\Exment\Model\CustomTable;
use Exceedone\Exment\Model\CustomValue;

/**
 * The secrets of the logon check (ZRG design notes, Z-12 (b); decided 9: in Exment, never on the
 * PC) and the check itself (POST zrg/verify). The rules are LogonTotp; this reads and writes the rows.
 *
 * - zrg_totp: one row a user (user_id). The secret is encrypted with Laravel's key (APP_KEY): somebody
 *   who reads the table sees only that. The rows are made and changed only here (PluginValidator: not
 *   from the pages nor the data API); an administrator may delete one (a lost phone: the user registers again).
 * - The user is found by the Windows account of the user table (zrg_windows_account), compared as ZRG does.
 * - The secret and the code are never in an answer, a record or a log.
 */
class ZrgTotpStore
{
    const TABLE = 'zrg_totp';

    /**
     * POST zrg/verify: {machine_name, user_name (the Windows account of the session), code, session_id, source_address}.
     * The answer is {"result": "ok" | "invalid" | "locked" | "not_enrolled" | "ambiguous"} (200), or 400 when the
     * request is not one, 500 when the secret cannot be read (ZRG takes both as "Exment cannot be reached").
     *
     * @param mixed $body
     * @return array{0: int, 1: array<string, mixed>} [the HTTP status, the answer]
     */
    public static function verify($body, ?int $now = null): array
    {
        $now = $now ?? time();
        if (!is_array($body)) {
            return [400, ['message' => 'not an object']];
        }
        $code = $body['code'] ?? null;
        $user = is_string($body['user_name'] ?? null) ? trim($body['user_name']) : '';
        if ($user === '' || !LogonTotp::isCode($code)) {
            return [400, ['message' => 'user_name and a code of 6 digits are needed']];
        }

        [$found, $userId] = LogonTotp::findUser(static::accounts(), $user);
        if ($found !== LogonTotp::RESULT_OK) {
            return [200, ['result' => $found]];
        }

        $locked = false;
        $result = \DB::transaction(function () use ($userId, $code, $now, &$locked) {
            $row = static::row(intval($userId), true);
            if ($row === null) {
                return LogonTotp::RESULT_NOT_ENROLLED;
            }
            $secret = static::secretOf($row);
            if ($secret === null) {
                return null;
            }
            [$result, $state, $locked] = LogonTotp::attempt(static::stateOf($row), $secret, $code, $now);
            $row->setValue([
                'last_step' => $state['last_step'],
                'failed_count' => $state['failed_count'],
                'locked_until' => $state['locked_until'] !== null ? static::localTime($state['locked_until']) : null,
            ]);
            $row->save();
            return $result;
        });
        if ($result === null) {
            \Log::warning('ExmentZRG: the secret of the logon check of a user could not be read (APP_KEY changed?)');
            return [500, ['message' => 'the secret cannot be read']];
        }
        if ($locked) {
            ZrgStore::save([[
                'event_type' => 'LogonTotpLocked',
                'timestamp' => date('c', $now),
                'machine_name' => static::text($body['machine_name'] ?? ''),
                'session_id' => static::text($body['session_id'] ?? ''),
                'user_name' => $user,
                'source_address' => static::text($body['source_address'] ?? ''),
                'reason' => 'TooManyFailures',
                'action' => 'locked ' . LogonTotp::LOCK_MINUTES . ' minutes',
            ]]);
        }
        return [200, ['result' => $result]];
    }

    /**
     * Whether the user has registered an authenticator.
     */
    public static function enrolled(int $userId): bool
    {
        return static::row($userId) !== null;
    }

    /**
     * Register (or replace) the secret of a user. $step is the step of the code the user typed to show the
     * app has it: that code cannot be used again for a logon.
     */
    public static function enroll(int $userId, string $userCode, string $account, string $secret, int $step): void
    {
        \DB::transaction(function () use ($userId, $userCode, $secret, $step) {
            $row = static::row($userId, true) ?? CustomTable::getEloquent(self::TABLE)->getValueModel();
            $row->setValue([
                'user_id' => $userId,
                'user_code' => $userCode,
                'secret' => encrypt(LogonTotp::base32Encode($secret)),
                'last_step' => $step,
                'failed_count' => 0,
                'locked_until' => null,
                'enrolled_at' => date('Y-m-d H:i:s'),
            ]);
            $row->save();
        });
        ZrgStore::save([[
            'event_type' => 'LogonTotpEnrolled',
            'timestamp' => date('c'),
            'user_name' => $account,
            'exment_user' => $userCode,
            'reason' => 'Totp',
            'action' => 'registered',
        ]]);
    }

    /**
     * Remove the registration of a user. Whether there was one.
     */
    public static function remove(int $userId, string $userCode, string $account): bool
    {
        $row = static::row($userId);
        if ($row === null) {
            return false;
        }
        $row->delete();
        ZrgStore::save([[
            'event_type' => 'LogonTotpRemoved',
            'timestamp' => date('c'),
            'user_name' => $account,
            'exment_user' => $userCode,
            'reason' => 'Totp',
            'action' => 'removed',
        ]]);
        return true;
    }

    /**
     * The Windows accounts of the Exment users (id => account), only those that have one.
     *
     * @return array<int, string>
     */
    protected static function accounts(): array
    {
        $accounts = [];
        $users = CustomTable::getEloquent('user')->getValueModel()->query()->get();
        foreach ($users as $u) {
            /** @var CustomValue $u */
            $account = $u->getValue(ZrgSchema::USER_COLUMN);
            if (is_string($account) && trim($account) !== '') {
                $accounts[intval($u->id)] = trim($account);
            }
        }
        return $accounts;
    }

    protected static function row(int $userId, bool $lock = false): ?CustomValue
    {
        $table = CustomTable::getEloquent(self::TABLE);
        if (!$table) {
            return null;
        }
        $query = $table->getValueModel()->query()->where('value->user_id', $userId);
        if ($lock) {
            $query->lockForUpdate();
        }
        $row = $query->first();
        return $row instanceof CustomValue ? $row : null;
    }

    /**
     * The secret (raw bytes), or null when it cannot be read. Never logged.
     */
    protected static function secretOf(CustomValue $row): ?string
    {
        try {
            $text = decrypt(strval($row->getValue('secret') ?? ''));
        } catch (\Throwable $e) {
            return null;
        }
        return is_string($text) ? LogonTotp::base32Decode($text) : null;
    }

    /**
     * @return array{last_step: ?int, failed_count: int, locked_until: ?int}
     */
    protected static function stateOf(CustomValue $row): array
    {
        $last = $row->getValue('last_step');
        $locked = $row->getValue('locked_until');
        $lockedUntil = null;
        if (is_string($locked) && trim($locked) !== '') {
            try {
                $lockedUntil = Carbon::parse($locked, config('app.timezone'))->getTimestamp();
            } catch (\Throwable $e) {
                // not readable: locked for the full time from now, on the safe side
                $lockedUntil = time() + LogonTotp::LOCK_MINUTES * 60;
            }
        }
        return [
            'last_step' => is_numeric($last) ? intval($last) : null,
            'failed_count' => is_numeric($row->getValue('failed_count')) ? intval($row->getValue('failed_count')) : 0,
            'locked_until' => $lockedUntil,
        ];
    }

    protected static function localTime(int $unixTime): string
    {
        return Carbon::createFromTimestamp($unixTime)->setTimezone(config('app.timezone'))->format('Y-m-d H:i:s');
    }

    /**
     * @param mixed $value
     */
    protected static function text($value): string
    {
        return is_scalar($value) ? mb_substr(trim(strval($value)), 0, 200) : '';
    }
}
