<?php

namespace App\Plugins\ExmentZRG;

use Carbon\Carbon;
use Exceedone\Exment\Model\CustomTable;
use Exceedone\Exment\Model\CustomValue;

/**
 * Writes what ZRG sends to /zrg/events (an array of flat JSON objects; one object is taken too).
 *
 * - Every element that is an object with an event_type becomes a row of zrg_event. The kinds ZRG
 *   sends today (ZrgSchema::KNOWN_TYPES) have their usual fields in columns; every kind keeps all it
 *   was sent in payload. A kind not known here is kept too (unknown_type = yes): a ZRG newer than
 *   this plugin loses nothing.
 * - RecordDigest also goes to zrg_record_digest, and to the last head of its PC (zrg_machine).
 * - The PC (machine_name) gets its last time (zrg_machine.last_seen_at).
 * - An element that is not an object, or has no event_type, is not written (counted as invalid).
 */
class ZrgStore
{
    /** the most elements one request may carry (the same as the most ZRG keeps to send) */
    const MAX_ITEMS = 2000;

    /**
     * @param mixed $body the decoded JSON of the request
     * @return array{saved: int, unknown: int, invalid: int}
     */
    public static function save($body): array
    {
        $items = is_array($body) && static::isList($body) ? $body : [$body];
        $result = ['saved' => 0, 'unknown' => 0, 'invalid' => 0];
        $machines = [];
        foreach ($items as $item) {
            if (!is_array($item) || static::isList($item) || !is_string($item['event_type'] ?? null) || trim($item['event_type']) === '') {
                $result['invalid']++;
                continue;
            }
            $type = trim($item['event_type']);
            $known = in_array($type, ZrgSchema::KNOWN_TYPES, true);
            $machine = static::text($item['machine_name'] ?? '');
            $time = static::time($item['timestamp'] ?? null);

            $event = static::model('zrg_event');
            $event->setValue([
                'machine_name' => $machine,
                'event_type' => $type,
                'occurred_at' => $time,
                'session_id' => static::text($item['session_id'] ?? ''),
                'user_name' => static::text($item['user_name'] ?? ''),
                'source_address' => static::text($item['source_address'] ?? ''),
                'reason' => static::text($item['reason'] ?? ($item['policy_id'] ?? ($item['kind'] ?? ''))),
                'action' => static::text($item['action'] ?? ($item['direction'] ?? '')),
                'summary' => static::summary($type, $item),
                'payload' => json_encode($item, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'unknown_type' => $known ? '0' : '1',
            ]);
            $event->save();
            $result['saved']++;
            if (!$known) {
                $result['unknown']++;
            }

            if ($type === 'RecordDigest') {
                $digest = static::model('zrg_record_digest');
                $digest->setValue([
                    'machine_name' => $machine,
                    'folder' => static::text($item['folder'] ?? ''),
                    'session_id' => static::text($item['session_id'] ?? ''),
                    'seq' => is_numeric($item['seq'] ?? null) ? intval($item['seq']) : null,
                    'hash' => static::text($item['hash'] ?? ''),
                    'reason' => static::text($item['reason'] ?? ''),
                    'occurred_at' => $time,
                ]);
                $digest->save();
            }

            if ($machine !== '') {
                $last = $machines[$machine] ?? ['seen' => $time, 'digest' => null, 'digest_at' => null];
                if ($time > $last['seen']) {
                    $last['seen'] = $time;
                }
                if ($type === 'RecordDigest' && ($last['digest_at'] === null || $time >= $last['digest_at'])) {
                    $last['digest'] = (is_numeric($item['seq'] ?? null) ? intval($item['seq']) : '') . ':' . static::text($item['hash'] ?? '');
                    $last['digest_at'] = $time;
                }
                $machines[$machine] = $last;
            }
        }
        foreach ($machines as $name => $last) {
            static::touchMachine($name, $last['seen'], $last['digest'], $last['digest_at']);
        }
        return $result;
    }

    /**
     * The approvals ZRG reads: approved, for this PC (or for all PCs), started, not expired.
     * expires_at is given (an approval without one ends at the end of the day it was approved).
     *
     * @return array<int, array<string, mixed>>
     */
    public static function approvals(string $machine, ?Carbon $now = null): array
    {
        $now = $now ?? Carbon::now();
        $rows = [];
        $query = CustomTable::getEloquent('zrg_approval')->getValueModel()->query()
            ->where('value->status', 'approved');
        foreach ($query->get() as $approval) {
            /** @var CustomValue $approval */
            $target = trim(strval($approval->getValue('machine_name') ?? ''));
            if ($target !== '' && strcasecmp($target, $machine) !== 0) {
                continue;
            }
            $from = static::parse($approval->getValue('valid_from'));
            $expires = static::expiresAt($approval);
            if ($from !== null && $now->lt($from)) {
                continue;
            }
            if ($now->gte($expires)) {
                continue;
            }
            $row = [
                'action' => strval($approval->getValue('action') ?? 'allow'),
                'user_name' => strval($approval->getValue('user_name') ?? ''),
                'remote_address' => strval($approval->getValue('remote_address') ?? ''),
                'expires_at' => $expires->toIso8601String(),
            ];
            // the start limit (Z-12), only when there is one (an approval without it is as before). Kept in
            // the list after it passed: ZRG keeps an approval somebody logged on with until expires_at, and
            // does not use one nobody did. One that cannot be read goes as it is: ZRG does not use it.
            $startBy = static::startBy($approval);
            if ($startBy !== null) {
                $row['start_by'] = $startBy;
            }
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * The start limit of an approval for ZRG (ISO 8601), null when there is none.
     */
    public static function startBy(CustomValue $approval): ?string
    {
        $value = $approval->getValue('start_by');
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return null;
        }
        $time = static::parse($value);
        return $time !== null ? $time->toIso8601String() : static::text($value);
    }

    /**
     * The end of an approval: its expires_at, or the end of the day it was approved (updated).
     */
    public static function expiresAt(CustomValue $approval): Carbon
    {
        $expires = static::parse($approval->getValue('expires_at'));
        if ($expires !== null) {
            return $expires;
        }
        $approved = static::parse($approval->updated_at) ?? Carbon::now();
        return $approved->copy()->endOfDay();
    }

    protected static function touchMachine(string $name, string $seen, ?string $digest, ?string $digestAt): void
    {
        $table = CustomTable::getEloquent('zrg_machine');
        $row = $table->getValueModel()->query()->where('value->machine_name', $name)->first();
        if (!$row instanceof CustomValue) {
            $row = $table->getValueModel();
            $row->setValue('machine_name', $name);
        }
        $values = ['last_seen_at' => $seen];
        $before = static::text($row->getValue('last_seen_at') ?? '');
        if ($before !== '' && $before > $seen) {
            $values['last_seen_at'] = $before;
        }
        // the last head of the chain: only a newer one replaces it (an older one may come later, from a
        // PC that sends again after being offline)
        $digestBefore = static::text($row->getValue('last_digest_at') ?? '');
        if ($digest !== null && ($digestBefore === '' || strval($digestAt) >= $digestBefore)) {
            $values['last_digest'] = $digest;
            $values['last_digest_at'] = $digestAt;
        }
        $row->setValue($values);
        $row->save();
    }

    /**
     * One line people read.
     *
     * @param array<string, mixed> $item
     */
    public static function summary(string $type, array $item): string
    {
        $g = fn (string $k) => static::text($item[$k] ?? '');
        switch ($type) {
            case 'UnauthorizedConnection':
                return trim("{$g('kind')} {$g('action')}: {$g('user_name')} from {$g('source_address')}");
            case 'PolicyViolation':
                return trim("{$g('policy_id')} {$g('severity')}: {$g('title')}");
            case 'SessionTimeLimit':
                return trim("{$g('reason')} {$g('action')}: {$g('user_name')} from {$g('source_address')} (deadline {$g('deadline')})");
            case 'FileCopy':
                $hash = $g('sha256') !== '' ? substr($g('sha256'), 0, 12) : $g('hash_skipped');
                return trim("{$g('direction')} {$g('stage')}: {$g('name')} ({$g('size')} bytes, {$hash})");
            case 'DriveRedirection':
                $drives = is_array($item['drives'] ?? null) ? implode(', ', array_map('strval', $item['drives'])) : $g('drives');
                return trim("{$g('drive_count')} drives: {$drives}");
            case 'RecordDigest':
                return trim("{$g('reason')}: {$g('folder')} {$g('seq')}:" . substr($g('hash'), 0, 12));
            case 'ApprovalStartExpired':
                return trim("not started by {$g('start_by')}: {$g('user_name')} from {$g('source_address')} ({$g('action')})");
            case 'ConnectNow':
                return trim("{$g('status')}: {$g('user_name')} from {$g('remote_address')} to {$g('machine_name')} (until {$g('expires_at')})");
            case 'LogonVerified':
            case 'LogonVerificationFailed':
            case 'LogonVerificationSkipped':
                return trim("{$type} {$g('reason')} {$g('action')}: {$g('user_name')} from {$g('source_address')} (session {$g('session_id')}, attempts {$g('attempts')})");
            case 'LogonTotpEnrolled':
            case 'LogonTotpRemoved':
                return trim("{$type}: {$g('exment_user')} ({$g('user_name')})");
            case 'GatewayConnection':
                // the reason is left out when it only repeats the stage (ZRG sends the stage there when there is no reason), "to" when there is no PC
                $seconds = $g('duration_seconds') !== '' ? ", {$g('duration_seconds')} s" : '';
                $reason = $g('reason') !== $g('stage') ? " {$g('reason')}" : '';
                $to = $g('resource') !== '' ? " to {$g('resource')}" : '';
                return trim("{$g('stage')}{$reason}: {$g('user_name')} from {$g('source_address')}{$to} via {$g('machine_name')} (event {$g('gateway_event_id')}{$seconds})");
            case 'LogonTotpLocked':
                return trim("{$type} {$g('action')}: {$g('user_name')} from {$g('source_address')} on {$g('machine_name')}");
        }
        return mb_substr(json_encode($item, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: '', 0, 200);
    }

    protected static function model(string $table): CustomValue
    {
        return CustomTable::getEloquent($table)->getValueModel();
    }

    /**
     * @param mixed $value
     */
    protected static function text($value): string
    {
        if (is_array($value) || is_object($value)) {
            return mb_substr(json_encode($value, JSON_UNESCAPED_UNICODE) ?: '', 0, 1000);
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        return mb_substr(trim(strval($value ?? '')), 0, 1000);
    }

    /**
     * The time as Exment stores a datetime (local time of the site), now when not given or not readable.
     *
     * @param mixed $value
     */
    protected static function time($value): string
    {
        $time = static::parse($value) ?? Carbon::now();
        return $time->copy()->setTimezone(config('app.timezone'))->format('Y-m-d H:i:s');
    }

    /**
     * @param mixed $value
     */
    protected static function parse($value): ?Carbon
    {
        if ($value instanceof \DateTimeInterface) {
            return Carbon::instance($value);
        }
        if (!is_string($value) || trim($value) === '') {
            return null;
        }
        try {
            return Carbon::parse($value);
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @param array<mixed> $value
     */
    protected static function isList(array $value): bool
    {
        return $value === [] || array_keys($value) === range(0, count($value) - 1);
    }
}
