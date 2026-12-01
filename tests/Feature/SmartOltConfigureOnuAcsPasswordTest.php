<?php

namespace Tests\Feature;

use App\Models\AcsSetting;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\ZteCliProvisioningExecutor;
use App\Services\ZteOnuRunningConfigService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Halaman Configure ONU (CLI) tak pernah mengirim sandi ACS ke browser — baik dari config hasil
 * parse, teks running-config mentah, maupun skrip/keluaran CLI. Saat baris ACS harus ditulis
 * ulang tanpa sandi, server mengisinya: sandi ACS Pengaturan bila URL-nya sama, atau sandi yang
 * terpasang di ONU bila URL-nya sama dengan running-config.
 */
class SmartOltConfigureOnuAcsPasswordTest extends TestCase
{
    use RefreshDatabase;

    private const SETTINGS_SECRET = 'rahasiaAcs0800';

    private const ONU_SECRET = 'sandiLama0800';

    protected function setUp(): void
    {
        parent::setUp();

        AcsSetting::create([
            'url' => 'http://acs.contoh.test:7547',
            'username' => 'acspusat',
            'password' => self::SETTINGS_SECRET,
        ]);
    }

    private function makeOlt(): SnmpOlt
    {
        return SnmpOlt::create([
            'name' => 'OLT-UJI-C300',
            'vendor' => 'ZTE C300',
            'ip' => '10.30.0.33',
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'admin',
            'cli_password' => 'secret',
        ]);
    }

    private function raw(string $state = 'unlock'): string
    {
        return implode("\n", [
            'interface gpon-onu_1/3/16:51',
            '  name Uji-0800 Warung',
            '!',
            'pon-onu-mng gpon-onu_1/3/16:51',
            "  tr069-mgmt 1 state {$state}",
            '  tr069-mgmt 1 acs http://acs.lama.test:7547 validate basic username lama password '.self::ONU_SECRET,
            '!',
        ]);
    }

    /**
     * @param  list<string>  $raws  running-config berurutan yang "dibaca" dari OLT
     */
    private function fakeOlt(array $raws): object
    {
        $executor = new class extends ZteCliProvisioningExecutor
        {
            /** @var list<string> */
            public array $scripts = [];

            public function execute(SnmpOlt $olt, string $script, bool $largeOutput = false): array
            {
                $this->scripts[] = $script;

                // OLT menggemakan perintah yang diketik — termasuk sandinya.
                return ['ok' => true, 'error' => null, 'output' => "OLT-C300(config)# {$script}"];
            }
        };

        $service = new class($executor, $raws) extends ZteOnuRunningConfigService
        {
            public int $reads = 0;

            public function __construct(ZteCliProvisioningExecutor $executor, private array $raws)
            {
                parent::__construct($executor);
            }

            public function fetch(SnmpOlt $olt, int $slot, int $port, int $onuId): array
            {
                $raw = $this->raws[min($this->reads, count($this->raws) - 1)];
                $this->reads++;

                return ['ok' => true, 'error' => null, 'raw' => $raw, 'config' => $this->parse($raw)];
            }
        };

        $this->app->instance(ZteCliProvisioningExecutor::class, $executor);
        $this->app->instance(ZteOnuRunningConfigService::class, $service);

        return $executor;
    }

    /**
     * Baseline seperti yang diterima browser (sandi sudah dikosongkan server).
     *
     * @return array<string, mixed>
     */
    private function browserBaseline(string $state = 'unlock'): array
    {
        $config = app(ZteOnuRunningConfigService::class)->parse($this->raw($state));

        return [...$config, 'acs_password' => null, 'acs_password_set' => true];
    }

    private function assertNoSecret(string $content): void
    {
        $this->assertStringNotContainsString(self::ONU_SECRET, $content);
        $this->assertStringNotContainsString(self::SETTINGS_SECRET, $content);
    }

    public function test_form_never_sends_the_acs_password_to_the_browser(): void
    {
        $this->fakeOlt([$this->raw()]);

        $response = $this->actingAs(User::factory()->admin()->create())
            ->get(route('smartolt.onu.configure', [$this->makeOlt(), 3, 16, 51]));

        $response->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('SmartOlt/ConfigureOnu')
            ->where('config.acs_url', 'http://acs.lama.test:7547')
            ->where('config.acs_password', null)
            ->where('config.acs_password_set', true)
            ->where('raw', fn ($raw) => str_contains($raw, 'password ********')));
        $this->assertNoSecret($response->getContent());
    }

    public function test_switching_to_the_settings_acs_fills_its_password_on_the_server(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();

        $response = $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.item', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'acs_url' => 'http://acs.contoh.test:7547', 'acs_username' => 'acspusat', 'acs_password' => ''],
            ]);

        $response->assertOk()->assertJsonPath('ok', true)->assertJsonPath('config.acs_password_set', true);
        $this->assertNoSecret($response->getContent());
        $this->assertStringContainsString('password ********', (string) $response->json('script'));

        $this->assertCount(1, $executor->scripts);
        $this->assertStringContainsString(
            'tr069-mgmt 1 acs http://acs.contoh.test:7547 validate basic username acspusat password '.self::SETTINGS_SECRET,
            $executor->scripts[0],
        );
        $this->assertDatabaseHas('smartolt_onu_registrations', ['onu_id' => 51, 'status' => 'reconfigured']);
    }

    public function test_enabling_tr069_again_keeps_the_password_already_on_the_onu(): void
    {
        $executor = $this->fakeOlt([$this->raw('lock')]);
        $baseline = $this->browserBaseline('lock');

        $response = $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.item', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'tr069' => true],
            ]);

        $response->assertOk()->assertJsonPath('ok', true);
        $this->assertNoSecret($response->getContent());
        $this->assertStringContainsString('password '.self::ONU_SECRET, $executor->scripts[0]);
    }

    public function test_an_unknown_acs_url_without_a_password_is_refused(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();

        $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.item', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'acs_url' => 'http://acs.lain.test:7547', 'acs_password' => ''],
            ])
            ->assertStatus(422)
            ->assertJsonPath('error', 'acs_password_required');

        $this->assertSame([], $executor->scripts);
    }

    public function test_a_typed_password_is_used_but_never_echoed(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();

        $response = $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.item', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'acs_url' => 'http://acs.lain.test:7547', 'acs_password' => 'sandiBaru0800'],
            ]);

        $response->assertOk();
        $this->assertStringNotContainsString('sandiBaru0800', $response->getContent());
        $this->assertStringContainsString('password sandiBaru0800', $executor->scripts[0]);
    }

    public function test_full_form_apply_fills_the_password_or_refuses(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();
        $olt = $this->makeOlt();
        $admin = User::factory()->admin()->create();
        $route = route('smartolt.onu.configure.apply', [$olt, 3, 16, 51]);

        $this->actingAs($admin)
            ->post($route, ['baseline' => $baseline, 'config' => [...$baseline, 'acs_url' => 'http://acs.lain.test:7547', 'acs_password' => '']])
            ->assertRedirect()
            ->assertSessionHas('error', __('flash.acs_password_required'));
        $this->assertSame([], $executor->scripts);

        $this->actingAs($admin)
            ->post($route, ['baseline' => $baseline, 'config' => [...$baseline, 'acs_url' => 'http://acs.contoh.test:7547', 'acs_password' => '']])
            ->assertRedirect()
            ->assertSessionHas('error', __('flash.acs_password_required'));
        $this->assertSame([], $executor->scripts);

        $this->actingAs($admin)
            ->post($route, ['baseline' => $baseline, 'config' => [...$baseline, 'acs_url' => 'http://acs.contoh.test:7547', 'acs_username' => 'acspusat', 'acs_password' => '']])
            ->assertRedirect()
            ->assertSessionHas('success');
        $this->assertStringContainsString('password '.self::SETTINGS_SECRET, $executor->scripts[0]);
    }

    public function test_preview_masks_the_password(): void
    {
        $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();

        $response = $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.preview', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'acs_url' => 'http://acs.contoh.test:7547', 'acs_password' => ''],
            ]);

        $response->assertOk();
        $this->assertStringContainsString('password ********', (string) $response->json('script'));
        $this->assertNoSecret($response->getContent());
    }

    public function test_masked_pppoe_password_is_preserved_server_side_when_editing_wan(): void
    {
        $raw = $this->raw();
        $raw .= "\npon-onu-mng gpon-onu_1/3/16:51\n  wan-ip 1 mode pppoe username customer password private-pppoe vlan-profile VLAN100 host 1\n!";
        $executor = $this->fakeOlt([$raw]);
        $olt = $this->makeOlt();
        $admin = User::factory()->admin()->create();

        $response = $this->actingAs($admin)->get(route('smartolt.onu.configure', [$olt, 3, 16, 51]))->assertOk();
        $this->assertStringNotContainsString('private-pppoe', $response->getContent());
        $baseline = app(ZteOnuRunningConfigService::class)->parse($raw);
        $baseline['acs_password'] = null;
        $baseline['wan_ips'][0]['pppoe_password'] = '********';
        $target = $baseline;
        $target['wan_ips'][0]['vlan_profile'] = 'VLAN200';

        $result = $this->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), [
            'baseline' => $baseline, 'config' => $target,
        ])->assertOk();
        $this->assertStringContainsString('password private-pppoe vlan-profile VLAN200', $executor->scripts[0]);
        $this->assertStringNotContainsString('private-pppoe', $result->getContent());
    }

    public function test_unchanged_acs_writes_nothing_even_with_an_empty_password(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();

        $this->actingAs(User::factory()->admin()->create())
            ->postJson(route('smartolt.onu.configure.item', [$this->makeOlt(), 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'name' => 'Uji-0800 Toko'],
            ])
            ->assertOk();

        $this->assertCount(1, $executor->scripts);
        $this->assertStringNotContainsString('tr069-mgmt', $executor->scripts[0]);
    }

    public function test_reconfigure_rejects_acs_username_mismatch_for_settings_and_live_fallback(): void
    {
        $executor = $this->fakeOlt([$this->raw('lock')]);
        $baseline = $this->browserBaseline('lock');
        $olt = $this->makeOlt();
        $admin = User::factory()->admin()->create();

        // URL sama dengan Pengaturan tetapi username berbeda → wajib tolak tanpa meminjam sandi.
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'tr069' => true, 'acs_url' => 'http://acs.contoh.test:7547', 'acs_username' => 'lama', 'acs_password' => ''],
            ])
            ->assertStatus(422)
            ->assertJsonPath('error', 'acs_password_required');

        // URL sama dengan live ONU tetapi username diubah → wajib tolak tanpa meminjam sandi live ONU.
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'tr069' => true, 'acs_username' => 'userbaru', 'acs_password' => ''],
            ])
            ->assertStatus(422)
            ->assertJsonPath('error', 'acs_password_required');

        $this->assertSame([], $executor->scripts);
    }

    public function test_pppoe_restore_rejects_mismatched_username_mode_duplicate_or_masked_live_secret(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt();

        // 1) Username PPPoE berbeda dari live config saat target memakai ********.
        $rawPppoe = $this->raw()."\npon-onu-mng gpon-onu_1/3/16:51\n  wan-ip 1 mode pppoe username customer password private-pppoe vlan-profile VLAN100 host 1\n!";
        $executor = $this->fakeOlt([$rawPppoe]);
        $baseline = app(ZteOnuRunningConfigService::class)->parse($rawPppoe);
        $baseline['acs_password'] = null;
        $baseline['wan_ips'][0]['pppoe_password'] = '********';
        $target = $baseline;
        $target['wan_ips'][0]['pppoe_username'] = 'other-customer';

        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $target])
            ->assertStatus(422)
            ->assertJsonValidationErrors('config.wan_ips');
        $this->assertSame([], $executor->scripts);

        // 2) Target memakai nilai bintang tidak standar (****) pada PPPoE.
        $targetSameUser = $baseline;
        $targetSameUser['wan_ips'][0]['pppoe_password'] = '****';
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $targetSameUser])
            ->assertStatus(422)
            ->assertJsonValidationErrors('config.wan_ips');
        $this->assertSame([], $executor->scripts);

        // 3) Live config adalah DHCP (bukan PPPoE), target meminta reuse PPPoE.
        $rawDhcp = $this->raw()."\npon-onu-mng gpon-onu_1/3/16:51\n  wan-ip 1 mode dhcp vlan-profile VLAN100 host 1\n!";
        $executor = $this->fakeOlt([$rawDhcp]);
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $baseline])
            ->assertStatus(422)
            ->assertJsonValidationErrors('config.wan_ips');
        $this->assertSame([], $executor->scripts);

        // 4) Live config memiliki secret bertanda bintang (********) bukan secret asli.
        $rawStarred = $this->raw()."\npon-onu-mng gpon-onu_1/3/16:51\n  wan-ip 1 mode pppoe username customer password ******** vlan-profile VLAN100 host 1\n!";
        $executor = $this->fakeOlt([$rawStarred]);
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $baseline])
            ->assertStatus(422)
            ->assertJsonValidationErrors('config.wan_ips');
        $this->assertSame([], $executor->scripts);
    }

    public function test_masked_baseline_alone_does_not_block_explicit_wan_replacement_or_deletion(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt();
        // Simulasikan live fetch gagal — tetap tidak boleh memblokir penggantian eksplisit/penghapusan.
        $executor = new class extends ZteCliProvisioningExecutor
        {
            /** @var list<string> */
            public array $scripts = [];

            public function execute(SnmpOlt $olt, string $script, bool $largeOutput = false): array
            {
                $this->scripts[] = $script;

                return ['ok' => true, 'error' => null, 'output' => 'OLT-C300#'];
            }
        };
        $service = new class($executor) extends ZteOnuRunningConfigService
        {
            public function fetch(SnmpOlt $olt, int $slot, int $port, int $onuId): array
            {
                return ['ok' => false, 'error' => 'offline', 'raw' => '', 'config' => []];
            }
        };
        $this->app->instance(ZteCliProvisioningExecutor::class, $executor);
        $this->app->instance(ZteOnuRunningConfigService::class, $service);

        $baseline = [
            'name' => 'Uji-0800 Warung',
            'wan_ips' => [[
                'id' => 1, 'mode' => 'pppoe', 'pppoe_username' => 'customer', 'pppoe_password' => '********',
                'vlan_profile' => 'VLAN100', 'host' => 1, 'ping_response' => false, 'traceroute_response' => false,
            ]],
            'tr069' => false,
        ];

        // A) Ganti ke DHCP walau form masih membawa ******** di field tersembunyi pppoe_password.
        $toDhcp = $baseline;
        $toDhcp['wan_ips'][0]['mode'] = 'dhcp';
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $toDhcp])
            ->assertOk();
        $this->assertStringContainsString('wan-ip 1 mode dhcp vlan-profile VLAN100 host 1', $executor->scripts[0]);
        $this->assertStringNotContainsString('********', $executor->scripts[0]);

        // B) Ganti dengan password PPPoE baru eksplisit.
        $newPass = $baseline;
        $newPass['wan_ips'][0]['pppoe_password'] = 'sandiBaru99';
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $newPass])
            ->assertOk();
        $this->assertStringContainsString('password sandiBaru99', $executor->scripts[1]);

        // C) Hapus baris WAN-IP sepenuhnya.
        $deleted = [...$baseline, 'wan_ips' => []];
        $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), ['baseline' => $baseline, 'config' => $deleted])
            ->assertOk();
        $this->assertStringContainsString('no wan-ip 1', $executor->scripts[2]);
    }

    public function test_reconfigure_rejects_acs_sentinel_and_masked_stars_on_same_identity_but_allows_explicit_password_rotation(): void
    {
        $executor = $this->fakeOlt([$this->raw()]);
        $baseline = $this->browserBaseline();
        $olt = $this->makeOlt();
        $admin = User::factory()->admin()->create();

        // Sentinel maupun nilai bintang pada URL+username yang sama wajib ditolak tanpa menyentuh OLT.
        foreach ([AcsSetting::PASSWORD_REUSE, '****', '********'] as $badPassword) {
            $this->actingAs($admin)
                ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), [
                    'baseline' => $baseline,
                    'config' => [...$baseline, 'acs_password' => $badPassword],
                ])
                ->assertStatus(422)
                ->assertJsonPath('error', 'acs_password_required');

            $this->actingAs($admin)
                ->post(route('smartolt.onu.configure.apply', [$olt, 3, 16, 51]), [
                    'baseline' => $baseline,
                    'config' => [...$baseline, 'acs_password' => $badPassword],
                ])
                ->assertRedirect()
                ->assertSessionHas('error', __('flash.acs_password_required'));
        }

        $this->assertSame([], $executor->scripts);

        // Rotasi password eksplisit pada URL+username yang sama tetap berjalan dan tidak digemakan.
        $response = $this->actingAs($admin)
            ->postJson(route('smartolt.onu.configure.item', [$olt, 3, 16, 51]), [
                'baseline' => $baseline,
                'config' => [...$baseline, 'acs_password' => 'rotasiSandiBaru99'],
            ])
            ->assertOk();

        $this->assertCount(1, $executor->scripts);
        $this->assertStringContainsString('password rotasiSandiBaru99', $executor->scripts[0]);
        $this->assertStringNotContainsString('rotasiSandiBaru99', $response->getContent());
    }
}
