<?php

namespace Tests\Feature;

use App\Models\AcsSetting;
use App\Models\SmartOltOnuRegistration;
use App\Models\SmartOltProfile;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\Zte\OnuRegistrationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Validation\ValidationException;
use Tests\TestCase;

/**
 * Password CWMP dari Pengaturan tidak boleh sampai ke partner.
 *
 * Server mengisikan password tersimpan bila form mengirimnya kosong ke script yang
 * DIEKSEKUSI, tapi setiap script yang dikirim ke browser (preview, riwayat registrasi,
 * pesan galat) menyamarkannya jadi `********` ({@see AcsSetting::maskScript()}). ACS di
 * Pengaturan hanya melayani OLT global non-demo ({@see AcsSetting::servesOlt()}): OLT
 * privat partner dan OLT demo tak pernah menerima URL/password-nya.
 */
class AcsPasswordPartnerTest extends TestCase
{
    use RefreshDatabase;

    private const SECRET = 'rahasiaAcs0800';

    protected function setUp(): void
    {
        parent::setUp();

        AcsSetting::create([
            'url' => 'http://acs.contoh.test:7547',
            'username' => 'acspusat',
            'password' => self::SECRET,
        ]);
    }

    private function makeOlt(?User $owner = null, bool $demo = false): SnmpOlt
    {
        $olt = SnmpOlt::create([
            'name' => $owner ? 'OLT-MITRA-ACS' : ($demo ? 'OLT-DEMO-ACS' : 'OLT-GLOBAL-ACS'),
            'vendor' => 'ZTE C320',
            'ip' => $owner ? '10.41.0.3' : ($demo ? '10.41.0.4' : '10.41.0.2'),
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'is_demo' => $demo,
            'last_test_result' => [
                'ok' => true,
                'system' => ['sys_descr' => 'ZTE ZXA10 C320'],
                'port_onus' => ['1_1' => ['slot' => 1, 'port' => 1, 'onus' => []]],
            ],
        ]);

        if ($owner) {
            $olt->forceFill(['owner_user_id' => $owner->id])->save();
            $olt->partners()->syncWithoutDetaching([$owner->id]);
        }

        foreach (['onu_type' => 'ALL-ONT', 'tcont' => 'SERVER'] as $type => $name) {
            SmartOltProfile::create([
                'snmp_olt_id' => $olt->id, 'profile_type' => $type, 'name' => $name, 'is_active' => true,
            ]);
        }

        return $olt;
    }

    /**
     * @return array<string, mixed>
     */
    private function payload(): array
    {
        return [
            'serial_number' => 'ZTEGC0800001',
            'slot' => 1, 'port' => 1, 'onu_id' => 6,
            'customer_name' => 'Uji',
            'onu_type' => 'ALL-ONT',
            'tcont_profile' => 'SERVER',
            'vlan' => 100,
            'service_name' => 'ServiceName',
            'wan_mode' => 'pppoe',
            'tr069_enabled' => true,
            'acs_url' => 'http://acs.contoh.test:7547',
            'acs_username' => 'acspusat',
            'acs_password' => '',
        ];
    }

    public function test_global_olt_script_is_filled_with_the_stored_password_but_preview_masks_it(): void
    {
        $olt = $this->makeOlt();

        $this->actingAs(User::factory()->admin()->create(), 'sanctum')
            ->postJson("/api/v1/olts/{$olt->id}/register/preview", $this->payload())
            ->assertOk()
            ->assertJsonPath('data.script', fn ($s) => str_contains($s, 'password ********') && ! str_contains($s, self::SECRET));

        // Script yang dieksekusi tetap memakai password asli dari server.
        $this->assertStringContainsString(self::SECRET, app(OnuRegistrationService::class)->buildScript($olt, $this->payload()));
    }

    public function test_partner_preview_on_its_own_olt_never_receives_the_stored_password(): void
    {
        $partner = User::factory()->partner()->create();
        $olt = $this->makeOlt($partner);

        // API: tanpa password tersimpan, form partner wajib membawa password ACS-nya sendiri.
        $api = $this->actingAs($partner, 'sanctum')
            ->postJson("/api/v1/olts/{$olt->id}/register/preview", $this->payload());
        $api->assertStatus(422);
        $this->assertStringNotContainsString(self::SECRET, $api->getContent());

        // Web: preview toleran form parsial — tetap membangun script, tapi tanpa password Pengaturan.
        $web = $this->actingAs($partner)
            ->postJson(route('smartolt.register.preview', $olt), $this->payload());
        $web->assertOk();
        $this->assertStringNotContainsString(self::SECRET, $web->getContent());

        // Script yang dieksekusi pun tak memuatnya.
        $this->assertStringNotContainsString(self::SECRET, app(OnuRegistrationService::class)->buildScript($olt, [
            ...$this->payload(),
            'acs_password' => 'sandiMitra0800',
        ]));
    }

    public function test_partner_assigned_to_a_global_olt_only_sees_a_masked_password(): void
    {
        $olt = $this->makeOlt();
        $partner = User::factory()->partner()->create();
        $olt->partners()->syncWithoutDetaching([$partner->id]);

        $response = $this->actingAs($partner)
            ->postJson(route('smartolt.register.preview', $olt), $this->payload());

        $response->assertOk();
        $this->assertStringContainsString('password ********', (string) $response->json('script'));
        $this->assertStringNotContainsString(self::SECRET, $response->getContent());
    }

    public function test_acs_target_is_empty_for_partner_and_demo_olts(): void
    {
        $partnerOlt = $this->makeOlt(User::factory()->partner()->create());
        $demoOlt = $this->makeOlt(demo: true);
        $globalOlt = $this->makeOlt();

        $empty = ['url' => '', 'username' => '', 'password' => ''];
        $this->assertSame($empty, AcsSetting::resolved($partnerOlt));
        $this->assertSame($empty, AcsSetting::resolved($demoOlt));
        $this->assertSame('http://acs.contoh.test:7547', AcsSetting::resolved($globalOlt)['url']);
    }

    public function test_partner_gets_no_acs_target_without_an_olt(): void
    {
        $this->actingAs(User::factory()->partner()->create());

        $this->assertSame(['url' => '', 'username' => '', 'password' => ''], AcsSetting::resolved());
    }

    public function test_tr069_bulk_refuses_an_olt_without_a_target(): void
    {
        $partner = User::factory()->partner()->create();
        $olt = $this->makeOlt($partner);

        // OLT privat partner tak dilayani ACS Pengaturan — TR069 Massal tak punya target.
        $this->actingAs($partner)
            ->postJson(route('smartolt.tr069-bulk', ['olt' => $olt->id, 'slot' => 1, 'port' => 1]), ['execute' => false])
            ->assertStatus(422);
    }

    public function test_partner_can_register_with_its_own_acs_typed_in_the_form(): void
    {
        $partner = User::factory()->partner()->create();
        $olt = $this->makeOlt($partner);

        $response = $this->actingAs($partner, 'sanctum')
            ->postJson("/api/v1/olts/{$olt->id}/register/preview", [
                ...$this->payload(),
                'acs_url' => 'http://acs.mitra.test:7547',
                'acs_username' => 'mitra',
                'acs_password' => 'sandiMitra0800',
            ]);

        $response->assertOk();
        $this->assertStringContainsString('password ********', (string) $response->json('data.script'));
        $this->assertStringNotContainsString('sandiMitra0800', $response->getContent());
        $this->assertStringNotContainsString(self::SECRET, $response->getContent());
    }

    public function test_partial_previews_never_load_or_return_the_real_acs_password(): void
    {
        $olt = $this->makeOlt();
        $partner = User::factory()->partner()->create();
        $olt->partners()->syncWithoutDetaching([$partner->id]);
        $this->actingAs($partner);

        foreach (['', 'two words', "u\r\npassword fake"] as $username) {
            $response = $this->postJson(route('smartolt.register.preview', $olt), [
                ...$this->payload(), 'acs_username' => $username,
            ])->assertOk();
            $this->assertStringNotContainsString(self::SECRET, $response->getContent());
        }

        $this->assertSame('********', AcsSetting::resolved($olt, preview: true)['password']);
        $this->assertSame(self::SECRET, AcsSetting::resolved($olt)['password']);
    }

    public function test_mask_handles_partial_usernames_and_pppoe_echoes(): void
    {
        foreach (['', 'two words'] as $username) {
            $this->assertStringNotContainsString(self::SECRET, AcsSetting::maskScript(
                "tr069-mgmt 1 acs http://a validate basic username {$username} password ".self::SECRET,
            ));
        }
        $this->assertSame(
            'wan-ip 1 mode pppoe username user password ******** vlan-profile V100 host 1',
            AcsSetting::maskScript('wan-ip 1 mode pppoe username user password pppoe-secret vlan-profile V100 host 1'),
        );
    }

    public function test_mask_keeps_an_empty_password_from_swallowing_the_next_token(): void
    {
        $this->assertSame(
            'tr069-mgmt 1 acs http://a validate basic username u password ********',
            AcsSetting::maskScript('tr069-mgmt 1 acs http://a validate basic username u password s3cret'),
        );
        $this->assertSame(
            'acs http://a validate basic username u password  tag pri 0',
            AcsSetting::maskScript('acs http://a validate basic username u password  tag pri 0'),
        );
    }

    public function test_custom_acs_url_or_username_with_blank_password_is_rejected_and_old_input_never_leaks_secret(): void
    {
        $olt = $this->makeOlt();
        $partner = User::factory()->partner()->create();
        $olt->partners()->syncWithoutDetaching([$partner->id]);
        $admin = User::factory()->admin()->create();

        // 1) Partner assigned to global OLT can still provision flat/API/advanced when URL + username match settings.
        $this->actingAs($partner, 'sanctum')
            ->postJson("/api/v1/olts/{$olt->id}/register", [...$this->payload(), 'execute' => false])
            ->assertOk()
            ->assertJsonPath('data.status', 'generated');

        // 2) Custom URL or custom username with blank password is rejected across flat web/API, C600, and nested advanced.
        foreach ([
            ['acs_url' => 'http://acs.custom.test:7547'],
            ['acs_username' => 'otheruser'],
        ] as $override) {
            $this->actingAs($admin, 'sanctum')
                ->postJson("/api/v1/olts/{$olt->id}/register", [...$this->payload(), ...$override, 'execute' => false])
                ->assertStatus(422)
                ->assertJsonValidationErrors('acs_password');

            $this->actingAs($partner)
                ->post(route('smartolt.register.store', $olt), [...$this->payload(), ...$override, 'execute' => false])
                ->assertSessionHasErrors('acs_password');

            // Preview remains placeholder-safe without leaking real secret.
            $preview = $this->actingAs($partner)
                ->postJson(route('smartolt.register.preview', $olt), [...$this->payload(), ...$override])
                ->assertOk();
            $this->assertStringContainsString('password ********', (string) $preview->json('script'));
            $this->assertStringNotContainsString(self::SECRET, $preview->getContent());
        }

        // 3) Nested advanced registration preserves assigned partner on global OLT with matching URL+username,
        // and rejects custom URL/username without explicit password.
        $advancedBase = [
            'serial_number' => 'ZTEGC0800099',
            'slot' => 1, 'port' => 1, 'onu_id' => 9, 'onu_type' => 'ALL-ONT',
            'execute' => false,
            'config' => [
                'name' => 'AdvPartner',
                'tconts' => [['id' => 1, 'name' => '1', 'profile' => 'SERVER']],
                'gemports' => [['id' => 1, 'name' => '1', 'tcont' => 1]],
                'service_ports' => [['id' => 1, 'vport' => 1, 'user_vlan' => 100, 'vlan' => 100]],
                'services' => [['name' => 'ServiceName', 'mode' => 'vlanpri', 'gem' => 1, 'cos' => 0, 'vlan' => 100]],
                'wan_ips' => [],
                'tr069' => true,
                'acs_url' => 'http://acs.contoh.test:7547',
                'acs_username' => 'acspusat',
                'acs_password' => '',
            ],
        ];

        $this->actingAs($partner)
            ->post(route('smartolt.register.advanced.store', $olt), $advancedBase)
            ->assertRedirect(route('smartolt.registrations', $olt));
        $advReg = SmartOltOnuRegistration::where('serial_number', 'ZTEGC0800099')->firstOrFail();
        $this->assertStringContainsString('password '.self::SECRET, $advReg->cli_script);

        $badAdv = $advancedBase;
        $badAdv['config']['acs_username'] = 'custom-user';
        $this->actingAs($partner)
            ->post(route('smartolt.register.advanced.store', $olt), $badAdv)
            ->assertSessionHasErrors('config.acs_password');

        // 4) Failed validation on another field never flashes real ACS secret into session old input.
        $failOtherField = $this->actingAs($admin)
            ->post(route('smartolt.register.store', $olt), [...$this->payload(), 'vlan' => 99999, 'execute' => false]);
        $failOtherField->assertSessionHasErrors('vlan');
        $this->assertNotSame(self::SECRET, session()->getOldInput('acs_password'));
        $this->assertStringNotContainsString(self::SECRET, json_encode(session()->getOldInput()) ?: '');

        // 5) Direct service call also enforces URL+username pairing.
        try {
            app(OnuRegistrationService::class)->buildScript($olt, [...$this->payload(), 'acs_username' => 'other']);
            $this->fail('Expected ValidationException for mismatched acs_username.');
        } catch (ValidationException $e) {
            $this->assertArrayHasKey('acs_password', $e->errors());
        }

        // 6) C600 preserves assigned partner on global OLT with matching URL+username and rejects mismatch.
        $c600 = SnmpOlt::create([
            'name' => 'OLT-GLOBAL-C600',
            'vendor' => 'ZTE C600',
            'ip' => '10.41.0.55',
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'last_test_result' => ['ok' => true, 'system' => ['sys_descr' => 'ZXA10 C600']],
        ]);
        $c600->partners()->syncWithoutDetaching([$partner->id]);
        $c600Partner = $partner->fresh();

        $c600Payload = [
            'serial_number' => 'ZTEGC6000001',
            'slot' => 1, 'port' => 1, 'onu_id' => 5,
            'customer_name' => 'C600 Partner', 'onu_type' => 'F609',
            'internet_vlan' => 200, 'internet_tcont_profile' => '10MB',
            'mgmt_vlan' => 601, 'mgmt_tcont_profile' => 'MNG',
            'mgmt_ip' => '10.200.0.10', 'mgmt_mask' => '255.255.240.0', 'mgmt_gateway' => '10.200.0.1',
            'acs_url' => 'http://acs.contoh.test:7547',
            'acs_username' => 'acspusat',
            'acs_password' => '',
            'execute' => false,
        ];

        $this->actingAs($c600Partner, 'sanctum')
            ->postJson("/api/v1/olts/{$c600->id}/register", $c600Payload)
            ->assertOk()
            ->assertJsonPath('data.status', 'generated');
        $c600Reg = SmartOltOnuRegistration::where('serial_number', 'ZTEGC6000001')->firstOrFail();
        $this->assertStringContainsString('password '.self::SECRET, $c600Reg->cli_script);

        $this->actingAs($c600Partner, 'sanctum')
            ->postJson("/api/v1/olts/{$c600->id}/register", [...$c600Payload, 'acs_url' => 'http://acs.custom.test:7547'])
            ->assertStatus(422)
            ->assertJsonValidationErrors('acs_password');

        // All-stars masked values are not actual passwords on non-preview submissions.
        foreach (['****', '********'] as $stars) {
            $this->actingAs($admin, 'sanctum')
                ->postJson("/api/v1/olts/{$olt->id}/register", [...$this->payload(), 'acs_password' => $stars, 'execute' => false])
                ->assertStatus(422)
                ->assertJsonValidationErrors('acs_password');
        }
    }
}
