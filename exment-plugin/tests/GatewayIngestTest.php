<?php

// Z-11 5.2: what the ZRG on the RD Gateway server sends (event_type GatewayConnection) goes through ZrgStore::save, without Exment:
//   php exment-plugin/tests/GatewayIngestTest.php
// Exits 1 when one fails.
// The input is ZRG.Tests/Fixtures/Gateway/payload.json: made by ZRG.Tests/GatewaySyntheticFlowTests.cs from made-up RDG events
// (the wrapping is the shape of real events from a test VM; the fields follow Microsoft's message texts). The real 302/303 are
// to be checked again with a connection through a gateway.

namespace Exceedone\Exment\Model {
    // stand-ins: only what ZrgStore::save calls
    class CustomTable
    {
    }

    class CustomValue
    {
        /** @var array<int, array{table: string, values: array<string, mixed>}> */
        public static array $saved = [];
        public string $table;
        /** @var array<string, mixed> */
        public array $values = [];

        public function __construct(string $table)
        {
            $this->table = $table;
        }

        public function setValue($values): void
        {
            $this->values = array_merge($this->values, $values);
        }

        public function save(): void
        {
            static::$saved[] = ['table' => $this->table, 'values' => $this->values];
        }
    }
}

namespace {
    require __DIR__ . '/../ExmentZRG/ZrgSchema.php';
    require __DIR__ . '/../ExmentZRG/ZrgStore.php';

    use App\Plugins\ExmentZRG\ZrgStore;
    use Exceedone\Exment\Model\CustomValue;

    // the database, the time zone of the site and the PC table are not here
    class TestStore extends ZrgStore
    {
        /** @var array<string, string> */
        public static array $touched = [];

        protected static function model(string $table): CustomValue
        {
            return new CustomValue($table);
        }

        protected static function time($value): string
        {
            return is_string($value) ? $value : 'now';
        }

        protected static function touchMachine(string $name, string $seen, ?string $digest, ?string $digestAt): void
        {
            static::$touched[$name] = $seen;
        }
    }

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

    $items = json_decode(file_get_contents(__DIR__ . '/../../ZRG.Tests/Fixtures/Gateway/payload.json'), true);
    check('payload: 7 events', 7, count($items));

    $result = TestStore::save($items);
    check('save: counts', ['saved' => 7, 'unknown' => 0, 'invalid' => 0], $result);
    $rows = array_column(CustomValue::$saved, 'values');
    check('save: all into zrg_event', ['zrg_event'], array_values(array_unique(array_column(CustomValue::$saved, 'table'))));
    check('save: the gateway is the machine', ['GW-TEST' => '2026-12-03T03:00:11Z'], TestStore::$touched);

    $summaries = [
        'CapAuthorized: CORP\user1 from 198.51.100.7 via GW-TEST (event 200)',
        'CapDenied CapPolicy: CORP\user1 from 203.0.113.9 via GW-TEST (event 201)',
        'RapAuthorized: CORP\user1 from 198.51.100.7 to PC01.corp.example via GW-TEST (event 300)',
        'Connected: CORP\user1 from 198.51.100.7 to PC01.corp.example via GW-TEST (event 302)',
        'ConnectFailed ConnectError: CORP\user1 from 198.51.100.7 to PC09.corp.example via GW-TEST (event 304)',
        'Disconnected UserDisconnected: CORP\user1 from 198.51.100.7 to PC01.corp.example via GW-TEST (event 303, 600 s)',
        'Disconnected SessionTimeout: CORP\user1 from 2001:db8::7 to PC02.corp.example via GW-TEST (event 307, 7200 s)',
    ];
    foreach ($items as $i => $item) {
        $id = $item['gateway_event_id'];
        $row = $rows[$i];
        check("{$id}: event_type", 'GatewayConnection', $row['event_type']);
        check("{$id}: known", '0', $row['unknown_type']);
        check("{$id}: machine", 'GW-TEST', $row['machine_name']);
        check("{$id}: user", 'CORP\user1', $row['user_name']);
        check("{$id}: source is the real client", $item['source_address'], $row['source_address']);
        check("{$id}: reason", $item['reason'], $row['reason']);
        check("{$id}: time", $item['timestamp'], $row['occurred_at']);
        check("{$id}: summary", $summaries[$i], $row['summary']);
        check("{$id}: payload keeps all", $item, json_decode($row['payload'], true));
    }

    // the connection to the PC: the PC name is in the payload (target_machine) for the next step (the PC's ZRG learns the real client)
    check('302: target_machine', 'PC01', json_decode($rows[3]['payload'], true)['target_machine']);
    check('303: bytes', [7890, 123456], [$items[5]['bytes_transferred'], $items[5]['bytes_received']]);

    echo ($failed === 0 ? 'OK' : 'FAILED') . " ({$count} checks, {$failed} failed)\n";
    exit($failed === 0 ? 0 : 1);
}
