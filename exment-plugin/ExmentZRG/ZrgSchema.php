<?php

namespace App\Plugins\ExmentZRG;

use Exceedone\Exment\Model\CustomColumn;
use Exceedone\Exment\Model\CustomTable;
use Exceedone\Exment\Model\System;
use Exceedone\Exment\Services\TemplateImportExport\TemplateImporter;

/**
 * The tables of ZRG (design notes of the ZRG repository). Made the first time they
 * are needed (the API or the setup), with the template importer: a table already there is left as it
 * is (a column added later is added).
 *
 * - zrg_machine: one row a PC (the last time it sent, the last head of its record chain)
 * - zrg_event: every record ZRG sends (no edit, no delete: PluginValidator)
 * - zrg_record_digest: the heads of the record chains (RecordDigest), for --verify --digest
 * - zrg_approval: the approvals of connections (expires_at: the end of the day when not given;
 *   start_by: ZRG closes the IP when nobody logged on from it by then. Z-12)
 * - the column zrg_windows_account of the user table: the Windows account of the user (DOMAIN\user,
 *   user or a UPN), put by the administrators. "Connect now" (ExmentZRGConnect) puts it in user_name
 *   (Z-12; people cannot choose it on the page, so they cannot ask in someone else's name)
 * - zrg_totp: the secrets of the logon check (Z-12 (b)), encrypted; not in the menu; made and changed only
 *   by this plugin (ZrgTotpStore), deleted by an administrator to register again
 */
class ZrgSchema
{
    const TABLES = ['zrg_machine', 'zrg_event', 'zrg_record_digest', 'zrg_approval', 'zrg_totp'];

    /** the tables of the records: no edit, no delete */
    const RECORD_TABLES = ['zrg_event', 'zrg_record_digest'];

    /** the tables only this plugin writes: no making nor editing from the pages or the data API, deleting allowed */
    const PLUGIN_ONLY_TABLES = ['zrg_totp'];

    /** the kinds of events ZRG sends today (others are kept too, marked unknown_type) */
    const KNOWN_TYPES = ['UnauthorizedConnection', 'PolicyViolation', 'SessionTimeLimit', 'FileCopy', 'DriveRedirection', 'RecordDigest', 'ApprovalStartExpired', 'ConnectNow',
        'LogonVerified', 'LogonVerificationFailed', 'LogonVerificationSkipped', 'LogonTotpEnrolled', 'LogonTotpRemoved', 'LogonTotpLocked',
        // Z-11 5.2: what the ZRG on the RD Gateway server read (source_address is the real client; target_machine the PC)
        'GatewayConnection'];

    /** the column of the user table with the Windows account (Z-12) */
    const USER_COLUMN = 'zrg_windows_account';

    /** the columns added after the first tables (a site made before gets them the next time) */
    const ADDED_COLUMNS = [['zrg_approval', 'start_by']];

    public static function ready(): bool
    {
        return static::tablesReady() && CustomColumn::getEloquent(self::USER_COLUMN, 'user') !== null;
    }

    protected static function tablesReady(): bool
    {
        foreach (self::TABLES as $name) {
            if (!CustomTable::getEloquent($name)) {
                return false;
            }
        }
        foreach (self::ADDED_COLUMNS as [$table, $column]) {
            if (!CustomColumn::getEloquent($column, $table)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Make the tables and columns that are not there. Whether something was made.
     */
    public static function ensure(): bool
    {
        if (static::ready()) {
            return false;
        }
        if (!static::tablesReady()) {
            $importer = new TemplateImporter();
            $importer->import(static::template(), false, true);
            System::clearCache();
        }
        static::ensureUserColumn();
        return true;
    }

    /**
     * The column zrg_windows_account of the user table. The user table is a system table, so it is
     * not in the template (that would update the table itself): only the column is made, and one
     * already there is left as it is.
     */
    protected static function ensureUserColumn(): void
    {
        $user = CustomTable::getEloquent('user');
        if (!$user || CustomColumn::getEloquent(self::USER_COLUMN, 'user')) {
            return;
        }
        // the API calls ensure() each time: a failure here must not stop the records of ZRG
        try {
            \ExmentDB::transaction(function () use ($user) {
                CustomColumn::importTemplate(static::column(self::USER_COLUMN, 'Windows のアカウント（ZRG）', 'Windows account (ZRG)', 'text', [
                    'index_enabled' => '1',
                ]), false, ['system_flg' => false, 'parent' => $user]);
            });
        } catch (\Throwable $e) {
            \Log::warning('ExmentZRG: the user column ' . self::USER_COLUMN . ' could not be made: ' . $e->getMessage());
        }
        System::clearCache();
    }

    /**
     * @return array<string, mixed>
     */
    public static function template(): array
    {
        return [
            'template_name' => 'exment_zrg',
            'template_view_name' => 'ZRG',
            'description' => 'ZRG の記録と承認',
            'custom_tables' => [
                static::table('zrg_machine', 'ZRG の PC', 'ZRG PCs', 'ZRG のサービスが実行されている PC。記録が来るたびに最後の時刻を書きます。', 'fa-desktop', [
                    static::column('machine_name', 'PC の名前', 'PC name', 'text', ['required' => '1', 'unique' => '1', 'index_enabled' => '1']),
                    static::column('last_seen_at', '最後に記録が来た時刻', 'Last record at', 'datetime', ['index_enabled' => '1']),
                    static::column('last_digest', '最後の記録の鎖の先（連番:ハッシュ）', 'Last record chain head (seq:hash)', 'text', []),
                    static::column('last_digest_at', '最後の鎖の先の時刻', 'Last chain head at', 'datetime', []),
                    static::column('note', 'メモ', 'Note', 'textarea', []),
                ]),
                static::table('zrg_event', 'ZRG の記録', 'ZRG records', 'ZRG のサービスが送った記録。編集・削除できません。', 'fa-shield', [
                    static::column('machine_name', 'PC の名前', 'PC name', 'text', ['index_enabled' => '1']),
                    static::column('event_type', '種類', 'Type', 'text', ['index_enabled' => '1']),
                    static::column('occurred_at', '起きた時刻', 'Occurred at', 'datetime', ['index_enabled' => '1']),
                    static::column('session_id', 'セッション', 'Session', 'text', []),
                    static::column('user_name', 'ユーザー', 'User', 'text', ['index_enabled' => '1']),
                    static::column('source_address', '接続元', 'Source address', 'text', []),
                    static::column('reason', '理由', 'Reason', 'text', []),
                    static::column('action', 'したこと', 'Action', 'text', []),
                    static::column('summary', 'まとめ', 'Summary', 'text', ['freeword_search' => '1']),
                    static::column('payload', '送られた内容（JSON）', 'Payload (JSON)', 'textarea', []),
                    static::column('unknown_type', '知らない種類', 'Unknown type', 'yesno', ['default' => '0']),
                ]),
                static::table('zrg_record_digest', 'ZRG の記録の鎖の先', 'ZRG record chain heads', 'ZRG の記録（session_*）の manifest の鎖の先。ZRGAgent.exe --verify <フォルダー> --digest <連番:ハッシュ> で照合します。編集・削除できません。', 'fa-link', [
                    static::column('machine_name', 'PC の名前', 'PC name', 'text', ['index_enabled' => '1']),
                    static::column('folder', 'フォルダー', 'Folder', 'text', ['index_enabled' => '1']),
                    static::column('session_id', 'セッション', 'Session', 'text', []),
                    static::column('seq', '連番', 'Sequence', 'integer', []),
                    static::column('hash', 'ハッシュ', 'Hash', 'text', []),
                    static::column('reason', '理由', 'Reason', 'text', []),
                    static::column('occurred_at', '時刻', 'Time', 'datetime', ['index_enabled' => '1']),
                ]),
                static::table('zrg_approval', 'ZRG の接続の承認', 'ZRG connection approvals', 'RDP の接続の許可。承認したものを、期限まで ZRG が通します（期限を決めないときは、その日の終わりまで）。', 'fa-check-square-o', [
                    static::column('machine_name', 'PC の名前（空なら全部の PC）', 'PC name (empty: all PCs)', 'text', ['index_enabled' => '1']),
                    static::column('user_name', 'ユーザー', 'User', 'text', []),
                    static::column('remote_address', '接続元の IP', 'Source IP', 'text', ['required' => '1']),
                    static::column('action', '許可・取り消し', 'Allow or revoke', 'select_valtext', ['required' => '1', 'default' => 'allow', 'select_item_valtext' => "allow,許可\nrevoke,取り消し"]),
                    static::column('status', '状態', 'Status', 'select_valtext', ['required' => '1', 'default' => 'requested', 'index_enabled' => '1', 'select_item_valtext' => "requested,申請中\napproved,承認\nrejected,却下"]),
                    static::column('valid_from', '開始', 'From', 'datetime', []),
                    static::column('start_by', '開始期限（この時までにログオンがなければ ZRG が閉じる）', 'Start by (ZRG closes access if no one has logged on by then)', 'datetime', []),
                    static::column('expires_at', '期限', 'Expires at', 'datetime', []),
                    static::column('reason', '理由', 'Reason', 'textarea', []),
                ]),
                static::table('zrg_totp', 'ZRG のログオンの確認の登録', 'ZRG logon check registrations', 'ログオンの確認（認証アプリの 6 桁）の秘密。暗号化して保存します。画面・データの API からは作成・編集できません（削除すると、その人は再登録が必要です）。', 'fa-key', [
                    static::column('user_id', 'ユーザーの ID', 'User ID', 'integer', ['required' => '1', 'unique' => '1', 'index_enabled' => '1']),
                    static::column('user_code', 'ユーザー', 'User', 'text', []),
                    static::column('secret', '秘密（暗号化）', 'Secret (encrypted)', 'textarea', []),
                    static::column('last_step', '最後に通ったコードの時間の番号', 'Time step of the last accepted code', 'integer', []),
                    static::column('failed_count', '続けて違えた回数', 'Consecutive failures', 'integer', []),
                    static::column('locked_until', '止めている期限', 'Locked until', 'datetime', []),
                    static::column('enrolled_at', '登録した時刻', 'Registered at', 'datetime', []),
                ], false),
            ],
        ];
    }

    /**
     * @param array<int, array<string, mixed>> $columns
     * @return array<string, mixed>
     */
    protected static function table(string $name, string $ja, string $en, string $description, string $icon, array $columns, bool $showList = true): array
    {
        return [
            'table_name' => $name,
            'table_view_name' => $ja,
            'description' => $description,
            'system_flg' => '0',
            'showlist_flg' => $showList ? '1' : '0',
            'order' => '0',
            'options' => ['search_enabled' => '1', 'icon' => $icon, 'name_locale_en' => $en],
            'custom_columns' => $columns,
        ];
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    protected static function column(string $name, string $ja, string $en, string $type, array $options): array
    {
        return [
            'column_name' => $name,
            'column_view_name' => $ja,
            'column_type' => $type,
            'description' => null,
            'system_flg' => '0',
            'order' => '0',
            'options' => $options + [
                'name_locale_en' => $en,
                'select_import_table_name' => null,
                'select_import_column_name' => null,
                'select_export_table_name' => null,
                'select_export_column_name' => null,
            ],
        ];
    }
}
