<?php

namespace Tests\Feature;

use App\Http\Controllers\ReportController;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\Report\ReportService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Tests\TestCase;

class ReportCsvSecurityTest extends TestCase
{
    use RefreshDatabase;

    public function test_csv_neutralizes_formula_prefixes_but_preserves_negative_numbers_and_rx_readings(): void
    {
        $dangerous = [
            '=1+1', '+1+1', '@SUM(1,2)', "\t=1+1", "\r=1+1",
            '+19.5', '+1e3', "\t19.5", "\r-19.5",
            '-1+1', '-cmd|\' /C calc\'!A0', '-19.5+1', '-21.300 dBm+1',
        ];
        $safe = ['-19.5', '-21', '-1.95e1', '0', '19.5', 'OLT & customer', ''];
        $rows = array_map(fn ($value) => ['value' => $value, 'rx_power' => $value], [...$dangerous, ...$safe]);
        $rows[] = ['value' => -19.5, 'rx_power' => '-21.300 dBm'];
        $rows[] = ['value' => -21, 'rx_power' => '-19.50 dBm'];
        $rows[] = ['value' => '-21.300 dBm', 'rx_power' => '-21.300 dBm=1+1'];
        $rows[] = ['rx_power' => ''];

        $reports = $this->mock(ReportService::class);
        $reports->shouldReceive('build')->once()->andReturn([
            'columns' => [
                ['key' => 'value', 'label' => '=Header'],
                ['key' => 'rx_power', 'label' => 'RX Power'],
            ],
            'rows' => $rows,
        ]);

        $response = (new ReportController($reports))->exportCsv(Request::create('/reports/export/csv'));
        ob_start();
        $response->sendContent();
        $csv = ob_get_clean();
        $this->assertSame("\xEF\xBB\xBF", substr($csv, 0, 3));
        $stream = fopen('php://memory', 'r+');
        fwrite($stream, substr($csv, 3));
        rewind($stream);
        $this->assertSame(["'=Header", 'RX Power'], fgetcsv($stream));

        foreach ($dangerous as $value) {
            $this->assertSame(["'".$value, "'".$value], fgetcsv($stream), $value);
        }
        foreach ($safe as $value) {
            $this->assertSame([$value, $value], fgetcsv($stream), $value);
        }
        $this->assertSame(['-19.5', '-21.300 dBm'], fgetcsv($stream));
        $this->assertSame(['-21', '-19.50 dBm'], fgetcsv($stream));
        $this->assertSame(["'-21.300 dBm", "'-21.300 dBm=1+1"], fgetcsv($stream));
        $this->assertSame(['', ''], fgetcsv($stream));
        fclose($stream);
    }

    public function test_csv_route_escapes_olt_and_onu_names_without_changing_report_service_rx_format(): void
    {
        SnmpOlt::create([
            'name' => '=HYPERLINK("https://example.invalid","OLT")',
            'vendor' => 'ZTE C320',
            'ip' => '10.40.0.2',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'last_test_result' => [
                'ok' => true,
                'port_onus' => ['1_1' => ['onus' => [[
                    'onu_id' => 1, 'online' => true, 'serial_number' => '-1+1',
                    'name' => '@SUM(1,2)', 'rx_power_dbm' => -21.3,
                ]]]],
            ],
        ]);

        $response = $this->actingAs(User::factory()->create())
            ->get(route('reports.export.csv', ['type' => 'onu']))
            ->assertOk();

        $stream = fopen('php://memory', 'r+');
        fwrite($stream, substr($response->streamedContent(), 3));
        rewind($stream);
        fgetcsv($stream);
        $row = fgetcsv($stream);
        fclose($stream);

        $this->assertSame("'=HYPERLINK(\"https://example.invalid\",\"OLT\")", $row[0]);
        $this->assertSame("'-1+1", $row[3]);
        $this->assertSame("'@SUM(1,2)", $row[4]);
        $this->assertSame('-21.30 dBm', $row[5]);
    }
}
