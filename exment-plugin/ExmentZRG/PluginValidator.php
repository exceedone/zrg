<?php

namespace App\Plugins\ExmentZRG;

use Exceedone\Exment\Services\Plugin\PluginValidatorBase;

/**
 * The records of ZRG (zrg_event, zrg_record_digest) cannot be written, edited or deleted from the
 * pages or the data API, administrators included: they are there to show whether the records on the PC
 * were changed. Only this plugin's API writes them (it saves the models directly, which is not
 * validated). The approvals and the PCs are not concerned (they are not target tables).
 *
 * The registrations of the logon check (zrg_totp, Z-12 (b)) cannot be made or edited either (a secret,
 * the count of failures or the last code used must not be put by hand), but may be deleted (an
 * administrator deletes the one of a lost phone; the user registers again).
 */
class PluginValidator extends PluginValidatorBase
{
    const MESSAGE_EDIT = 'ZRG の記録は編集できません（ZRG のサービスだけが書きます）。 / ZRG records cannot be edited.';
    const MESSAGE_DELETE = 'ZRG の記録は削除できません。 / ZRG records cannot be deleted.';
    const MESSAGE_TOTP = 'ログオンの確認の登録は「ZRG のいまつなぐ」の画面でします（ここでは作成・編集はできません。削除はできます）。 / Register on the "ZRG: connect now" page (you cannot create or edit it here; you can delete it).';

    /**
     * @return bool
     */
    public function validate()
    {
        if (isset($this->custom_table) && in_array($this->custom_table->table_name, ZrgSchema::PLUGIN_ONLY_TABLES, true)) {
            $this->messages['user_id'] = self::MESSAGE_TOTP;
            return false;
        }
        if (!isset($this->custom_table) || !in_array($this->custom_table->table_name, ZrgSchema::RECORD_TABLES, true)) {
            return true;
        }
        $this->messages['event_type'] = self::MESSAGE_EDIT;
        $this->messages['machine_name'] = self::MESSAGE_EDIT;
        return false;
    }

    /**
     * @param mixed $model
     * @return array<string, mixed>|null
     */
    public function validateDestroy($model)
    {
        $table = $model->custom_table ?? null;
        if (!isset($table) || !in_array($table->table_name, ZrgSchema::RECORD_TABLES, true)) {
            return null;
        }
        return ['status' => false, 'message' => self::MESSAGE_DELETE];
    }
}
