<?php

namespace App\Plugins\ExmentZRG;

use Exceedone\Exment\Services\Plugin\PluginApiBase;

/**
 * The API ZRG calls (ExmentApiUrl = https://<site>/admin/api/plugins/exment_zrg):
 *
 * - POST zrg/events: what the service sends (ZrgStore::save). Answers {"saved","unknown","invalid"}.
 * - GET zrg/approvals?machine=<name>: the approvals in force for that PC (ZrgStore::approvals).
 * - POST zrg/setup: makes the tables (they are also made the first time the API is called).
 * - POST zrg/verify: the logon check (Z-12 (b)): whether the 6 digits are right for the Exment user of
 *   that Windows account (ZrgTotpStore::verify). The secret never leaves Exment.
 *
 * The caller is a user of Exment with an API key (Authorization: Bearer) and the permission to use
 * this plugin (Exment checks it before calling: AuthenticatePluginApi).
 */
class PluginApi extends PluginApiBase
{
    /**
     * @return \Illuminate\Http\JsonResponse
     */
    public function events()
    {
        ZrgSchema::ensure();
        $body = request()->json()->all();
        if (!is_array($body) || $body === []) {
            return response()->json(['saved' => 0, 'unknown' => 0, 'invalid' => 0, 'message' => 'no events'], 400);
        }
        $count = array_keys($body) === range(0, count($body) - 1) ? count($body) : 1;
        if ($count > ZrgStore::MAX_ITEMS) {
            return response()->json(['message' => 'too many events: ' . $count . ' (at most ' . ZrgStore::MAX_ITEMS . ')'], 413);
        }
        return response()->json(ZrgStore::save($body));
    }

    /**
     * @return \Illuminate\Http\JsonResponse
     */
    public function approvals()
    {
        ZrgSchema::ensure();
        $machine = trim(strval(request()->query('machine', '')));
        return response()->json(ZrgStore::approvals($machine));
    }

    /**
     * @return \Illuminate\Http\JsonResponse
     */
    public function verify()
    {
        ZrgSchema::ensure();
        [$status, $answer] = ZrgTotpStore::verify(request()->json()->all());
        return response()->json($answer, $status);
    }

    /**
     * @return \Illuminate\Http\JsonResponse
     */
    public function setup()
    {
        $made = ZrgSchema::ensure();
        return response()->json(['made' => $made, 'ready' => ZrgSchema::ready()]);
    }
}
