<?php

namespace Tests\Feature\Api;

use App\Models\AlarmEvent;
use App\Models\GenieacsDeviceMap;
use App\Models\Odp;
use App\Models\SnmpOlt;
use App\Models\User;
use App\Services\ZteRemoteOnuService;
use App\Support\ApiAbilities;
use App\Support\Telnet\TelnetTicket;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use InvalidArgumentException;
use Laravel\Sanctum\TransientToken;
use Mockery;
use Tests\TestCase;

class ApiKeyScopeTest extends TestCase
{
    use RefreshDatabase;

    private function seedOlt(
        string $name,
        string $ip,
        ?int $ownerUserId = null,
        bool $demo = false,
        string $serial = 'ZTEGC0000001',
    ): SnmpOlt {
        $olt = SnmpOlt::create([
            'name' => $name,
            'vendor' => 'ZTE C320',
            'ip' => $ip,
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
            'cli_transport' => 'telnet',
            'cli_port' => 23,
            'cli_username' => 'zte',
            'cli_password' => 'secret123',
            'polling_enabled' => true,
            'is_demo' => $demo,
            'last_test_result' => [
                'ok' => true,
                'system' => ['sys_name' => $name, 'sys_descr' => 'ZTE ZXA10 C320'],
                'ports' => [
                    ['name' => 'gpon-olt_1/1/1', 'slot' => 1, 'port' => 1, 'if_index' => 285278209, 'oper_status' => 'up'],
                ],
                'port_onus' => [
                    '1_1' => [
                        'slot' => 1,
                        'port' => 1,
                        'count' => 1,
                        'refreshed_at' => '2026-06-28T10:00:00+07:00',
                        'onus' => [
                            [
                                'onu_id' => 1,
                                'slot' => 1,
                                'port' => 1,
                                'if_index' => 123,
                                'serial_number' => $serial,
                                'name' => 'Pelanggan-'.$name,
                                'online' => true,
                                'rx_power_dbm' => -20.0,
                            ],
                        ],
                    ],
                ],
                'unconfigured_onus' => [
                    'ok' => true,
                    'count' => 1,
                    'refreshed_at' => '2026-06-28T10:05:00+07:00',
                    'onus' => [['serial_number' => 'ZTEGCNEW0001', 'slot' => 1, 'port' => 1]],
                ],
            ],
        ]);

        if ($ownerUserId !== null) {
            $olt->forceFill(['owner_user_id' => $ownerUserId])->save();
        }

        return $olt;
    }

    /**
     * Reset guard Sanctum antar-request dalam satu test agar token sebelumnya tak terbawa.
     */
    private function freshRequest(): static
    {
        $this->app['auth']->forgetGuards();

        return $this->flushHeaders();
    }

    public function test_api_abilities_contract_and_for_token_validation(): void
    {
        $this->assertSame([
            'olt:read',
            'onu:rename',
            'onu:vlan',
            'onu:control',
            'onu:delete',
            'olt:vlan',
            'olt:config:save',
            'olt:telnet',
        ], ApiAbilities::permissions());

        $this->assertSame([
            'goradius' => [
                'olt:read',
                'onu:rename',
                'onu:vlan',
                'onu:control',
                'olt:config:save',
            ],
            'read_only' => ['olt:read'],
            'full' => ['*'],
        ], ApiAbilities::presets());

        // Wildcard hanya sah jika allOlts === true dan oltIds === [].
        $this->assertSame(['*'], ApiAbilities::forToken(['*'], [], true));

        foreach ([
            fn () => ApiAbilities::forToken(['*'], [], false),
            fn () => ApiAbilities::forToken(['*'], [1], true),
            fn () => ApiAbilities::forToken(['*', ApiAbilities::OLT_READ], [], true),
            fn () => ApiAbilities::forToken([ApiAbilities::OLT_READ], [1], true),
            fn () => ApiAbilities::forToken(['unknown:perm'], [], true),
            fn () => ApiAbilities::forToken([ApiAbilities::OLT_SCOPE_ALL], [], true),
            fn () => ApiAbilities::forToken([ApiAbilities::OLT_READ], [0], false),
            fn () => ApiAbilities::forToken([ApiAbilities::OLT_READ], [-5], false),
            fn () => ApiAbilities::forToken([ApiAbilities::OLT_READ], ['abc'], false),
        ] as $invalid) {
            try {
                $invalid();
                $this->fail('Expected InvalidArgumentException was not thrown.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // Daftar OLT kosong + allOlts=false → penanda restricted saja (0 OLT, bukan semua).
        $this->assertSame(
            ['olt:read', 'olt-scope:restricted'],
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [], false),
        );

        // Dedup + urutkan OLT & izin secara kanonik.
        $this->assertSame(
            ['olt:read', 'onu:rename', 'olt-scope:restricted', 'olt:2', 'olt:5'],
            ApiAbilities::forToken([ApiAbilities::ONU_RENAME, ApiAbilities::OLT_READ, ApiAbilities::OLT_READ], [5, '2', 5], false),
        );

        $this->assertSame(
            ['olt:read', 'olt-scope:all'],
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [], true),
        );
    }

    public function test_api_abilities_fail_closed_semantics_and_describe_token(): void
    {
        // null → fail-closed.
        $this->assertFalse(ApiAbilities::isWildcard(null));
        $this->assertFalse(ApiAbilities::hasValidScope(null));
        $this->assertFalse(ApiAbilities::allows(null, ApiAbilities::OLT_READ));
        $this->assertSame([], ApiAbilities::allowedOltIds(null));
        $this->assertSame(
            ['abilities' => [], 'olt_scope_mode' => 'none', 'olt_ids' => []],
            ApiAbilities::describeToken(null),
        );

        // TransientToken (sesi web first-party) → wildcard.
        $transient = new TransientToken;
        $this->assertTrue(ApiAbilities::isWildcard($transient));
        $this->assertTrue(ApiAbilities::allows($transient, ApiAbilities::OLT_TELNET));
        $this->assertNull(ApiAbilities::allowedOltIds($transient));
        $this->assertSame(
            ['abilities' => ['*'], 'olt_scope_mode' => 'wildcard', 'olt_ids' => []],
            ApiAbilities::describeToken($transient),
        );

        $admin = User::factory()->admin()->create();

        // Legacy ['*']
        $wildcardToken = $admin->createToken('mobile', ['*'])->accessToken;
        $this->assertTrue(ApiAbilities::isWildcard($wildcardToken));
        $this->assertNull(ApiAbilities::allowedOltIds($wildcardToken));
        $this->assertSame(
            ['abilities' => ['*'], 'olt_scope_mode' => 'wildcard', 'olt_ids' => []],
            ApiAbilities::describeToken($wildcardToken),
        );

        // Valid restricted with IDs
        $scopedToken = $admin->createToken('scoped', ApiAbilities::forToken([ApiAbilities::OLT_READ, ApiAbilities::ONU_CONTROL], [7, 3]))->accessToken;
        $this->assertFalse(ApiAbilities::isWildcard($scopedToken));
        $this->assertTrue(ApiAbilities::hasValidScope($scopedToken));
        $this->assertTrue(ApiAbilities::allows($scopedToken, ApiAbilities::OLT_READ));
        $this->assertFalse(ApiAbilities::allows($scopedToken, ApiAbilities::ONU_DELETE));
        $this->assertSame([3, 7], ApiAbilities::allowedOltIds($scopedToken));
        $this->assertSame(
            ['abilities' => ['olt:read', 'onu:control'], 'olt_scope_mode' => 'restricted', 'olt_ids' => [3, 7]],
            ApiAbilities::describeToken($scopedToken),
        );

        // Valid restricted with empty IDs → mode none
        $emptyRestricted = $admin->createToken('empty-restricted', ApiAbilities::forToken([ApiAbilities::OLT_READ], [], false))->accessToken;
        $this->assertTrue(ApiAbilities::hasValidScope($emptyRestricted));
        $this->assertSame([], ApiAbilities::allowedOltIds($emptyRestricted));
        $this->assertSame(
            ['abilities' => ['olt:read'], 'olt_scope_mode' => 'none', 'olt_ids' => []],
            ApiAbilities::describeToken($emptyRestricted),
        );

        // Valid all-OLT restricted token
        $allToken = $admin->createToken('all', ApiAbilities::forToken([ApiAbilities::OLT_READ], [], true))->accessToken;
        $this->assertTrue(ApiAbilities::hasValidScope($allToken));
        $this->assertNull(ApiAbilities::allowedOltIds($allToken));
        $this->assertSame(
            ['abilities' => ['olt:read'], 'olt_scope_mode' => 'all', 'olt_ids' => []],
            ApiAbilities::describeToken($allToken),
        );

        // Malformed: missing scope marker, both markers, all+explicit ID, mixed wildcard → all fail closed.
        foreach ([
            ['olt:read'],
            ['olt:read', 'olt-scope:all', 'olt-scope:restricted'],
            ['olt:read', 'olt-scope:all', 'olt:1'],
            ['*', 'olt-scope:restricted', 'olt:1'],
        ] as $rawAbilities) {
            $bad = $admin->createToken('bad', $rawAbilities)->accessToken;
            $this->assertFalse(ApiAbilities::isWildcard($bad));
            $this->assertFalse(ApiAbilities::hasValidScope($bad));
            $this->assertFalse(ApiAbilities::allows($bad, ApiAbilities::OLT_READ));
            $this->assertSame([], ApiAbilities::allowedOltIds($bad));
            $this->assertSame('none', ApiAbilities::describeToken($bad)['olt_scope_mode']);
        }
    }

    public function test_x_api_key_header_dual_header_and_query_credential_rules(): void
    {
        $olt = $this->seedOlt('OLT-A', '10.40.0.2');
        $admin = User::factory()->admin()->create();
        $tokenA = $admin->createToken('a', ApiAbilities::forToken([ApiAbilities::OLT_READ], [$olt->id]))->plainTextToken;
        $tokenB = $admin->createToken('b', ApiAbilities::forToken([ApiAbilities::OLT_READ], [$olt->id]))->plainTextToken;

        // X-API-Key bekerja sama seperti Authorization: Bearer.
        $this->freshRequest()
            ->withHeader('X-API-Key', $tokenA)
            ->getJson('/api/v1/olts')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $olt->id);

        // Header ganda dengan token identik diizinkan.
        $this->freshRequest()
            ->withHeaders([
                'Authorization' => 'Bearer '.$tokenA,
                'X-API-Key' => $tokenA,
            ])
            ->getJson('/api/v1/olts')
            ->assertOk();

        // Header ganda yang saling bertentangan wajib ditolak 400.
        $this->freshRequest()
            ->withHeaders([
                'Authorization' => 'Bearer '.$tokenA,
                'X-API-Key' => $tokenB,
            ])
            ->getJson('/api/v1/olts')
            ->assertStatus(400);

        // Authorization non-Bearer + X-API-Key wajib ditolak 400.
        $this->freshRequest()
            ->withHeaders([
                'Authorization' => 'Basic dXNlcjpwYXNz',
                'X-API-Key' => $tokenA,
            ])
            ->getJson('/api/v1/olts')
            ->assertStatus(400);

        // X-API-Key kosong atau mengandung spasi ditolak 400.
        $this->freshRequest()
            ->withHeader('X-API-Key', '')
            ->getJson('/api/v1/olts')
            ->assertStatus(400);

        $this->freshRequest()
            ->withHeader('X-API-Key', 'Bearer '.$tokenA)
            ->getJson('/api/v1/olts')
            ->assertStatus(400);

        // Kredensial lewat query string selalu ditolak 400 (walau disertai header sah).
        foreach (['api_key', 'apikey', 'api-key', 'x-api-key', 'access_token', 'token'] as $param) {
            $this->freshRequest()
                ->getJson("/api/v1/olts?{$param}=".urlencode($tokenA))
                ->assertStatus(400);

            $this->freshRequest()
                ->withHeader('X-API-Key', $tokenA)
                ->getJson("/api/v1/olts?{$param}=".urlencode($tokenA))
                ->assertStatus(400);
        }
    }

    public function test_restricted_tokens_fail_closed_on_unrelated_routes_but_allow_me_and_logout(): void
    {
        $olt = $this->seedOlt('OLT-A', '10.40.0.2');
        $odp = Odp::create([
            'snmp_olt_id' => $olt->id,
            'name' => 'ODP-1',
            'slot' => 1,
            'port' => 1,
            'latitude' => -6.75,
            'longitude' => 111.03,
        ]);
        AlarmEvent::create([
            'snmp_olt_id' => $olt->id,
            'type' => 'onu_offline',
            'severity' => 'major',
            'status' => AlarmEvent::STATUS_ACTIVE,
            'scope' => 'onu',
            'slot' => 1,
            'port' => 1,
            'onu_id' => 1,
            'serial_number' => 'ZTEGC0000001',
            'signature' => 'sig-1',
            'message' => 'ONU offline',
            'first_seen_at' => now(),
            'last_seen_at' => now(),
        ]);
        GenieacsDeviceMap::create([
            'device_id' => 'dev-1',
            'serial_number' => 'ZTEGC0000001',
            'snmp_olt_id' => $olt->id,
            'slot' => 1,
            'port' => 1,
            'onu_id' => 1,
            'match_method' => GenieacsDeviceMap::METHOD_SERIAL,
            'last_inform_at' => now(),
        ]);

        $admin = User::factory()->admin()->create();
        $wildcard = $admin->createToken('mobile', ['*'])->plainTextToken;
        // Token terbatas dengan SEMUA 8 izin + olt-scope:all tetap tidak boleh akses rute non-integrasi.
        $restrictedAll = $admin->createToken(
            'integration-all',
            ApiAbilities::forToken(ApiAbilities::permissions(), [], true),
        )->plainTextToken;

        // Legacy '*' tetap jalan di rute agregat / mobile.
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/summary')->assertOk();
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/search?q=OLT')->assertOk();
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/alarms')->assertOk();
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/odps')->assertOk();
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/map')->assertOk();
        $this->freshRequest()->withToken($wildcard)->postJson('/api/v1/devices', ['token' => 'fcm-1'])->assertOk();

        // Token terbatas wajib 403 pada semua rute agregat, perangkat, ODP, peta, foto, dan ACS/WiFi.
        $forbiddenCalls = [
            ['GET', '/api/v1/summary', []],
            ['GET', '/api/v1/search?q=OLT', []],
            ['POST', '/api/v1/devices', ['token' => 'fcm-2']],
            ['DELETE', '/api/v1/devices', ['token' => 'fcm-1']],
            ['POST', '/api/v1/devices/test', []],
            ['GET', '/api/v1/alarms', []],
            ['GET', '/api/v1/odps', []],
            ['GET', "/api/v1/odps/{$odp->id}", []],
            ['GET', "/api/v1/odps/{$odp->id}/onus", []],
            ['GET', "/api/v1/odps/{$odp->id}/photo", []],
            ['POST', "/api/v1/odps/{$odp->id}/color", ['color' => '#22d3ee']],
            ['POST', "/api/v1/odps/{$odp->id}/photo", []],
            ['DELETE', "/api/v1/odps/{$odp->id}/photo", []],
            ['GET', '/api/v1/map', []],
            ['GET', "/api/v1/olts/{$olt->id}/onus/1/1/1/acs-clients", []],
            ['POST', "/api/v1/olts/{$olt->id}/onus/1/1/1/acs-wifi", ['ssid' => 'X', 'password' => '12345678', 'wlan_index' => 1]],
        ];

        foreach ($forbiddenCalls as [$method, $uri, $payload]) {
            $this->freshRequest()
                ->withHeader('X-API-Key', $restrictedAll)
                ->json($method, $uri, $payload)
                ->assertStatus(403, "Expected 403 for restricted token on {$method} {$uri}");
        }

        // Status publik tetap terbuka tanpa token & untuk token '*', namun menolak token terbatas.
        $this->freshRequest()->getJson('/api/v1/public/status')->assertOk();
        $this->freshRequest()->withToken($wildcard)->getJson('/api/v1/public/status')->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $restrictedAll)->getJson('/api/v1/public/status')->assertStatus(403);

        // /me dan /auth/logout tetap boleh bagi token terbatas, dan logout mencabut token itu sendiri.
        $this->freshRequest()
            ->withHeader('X-API-Key', $restrictedAll)
            ->getJson('/api/v1/me')
            ->assertOk()
            ->assertJsonPath('data.id', $admin->id);

        $this->freshRequest()
            ->withHeader('X-API-Key', $restrictedAll)
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        $this->freshRequest()
            ->withHeader('X-API-Key', $restrictedAll)
            ->getJson('/api/v1/me')
            ->assertStatus(401);
    }

    public function test_fine_grained_abilities_enforce_before_model_binding(): void
    {
        $olt = $this->seedOlt('OLT-A', '10.40.0.2');
        $admin = User::factory()->admin()->create();

        $readOnly = $admin->createToken('ro', ApiAbilities::forToken([ApiAbilities::OLT_READ], [$olt->id]))->plainTextToken;
        $renameOnly = $admin->createToken('rename', ApiAbilities::forToken([ApiAbilities::ONU_RENAME], [$olt->id]))->plainTextToken;
        $vlanOnly = $admin->createToken('vlan', ApiAbilities::forToken([ApiAbilities::ONU_VLAN], [$olt->id]))->plainTextToken;
        $noScopeMarker = $admin->createToken('malformed', [ApiAbilities::OLT_READ])->plainTextToken;

        // Read-only boleh membaca OLT/ONU, tapi 403 di aksi tulis — bahkan untuk OLT id tak ada
        // (EnsureApiAbility berjalan sebelum SubstituteBindings → tak ada oracle 404 vs 403).
        $this->freshRequest()->withHeader('X-API-Key', $readOnly)->getJson("/api/v1/olts/{$olt->id}")->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $readOnly)->getJson("/api/v1/olts/{$olt->id}/onus/1/1/1")->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $readOnly)->getJson("/api/v1/olts/{$olt->id}/unconfigured")->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $readOnly)->getJson("/api/v1/olts/{$olt->id}/register/options")->assertOk();

        foreach ([
            ['POST', '/api/v1/olts/999999/onus/1/1/1/name', ['name' => 'Baru']],
            ['POST', '/api/v1/olts/999999/onus/1/1/1/reboot', []],
            ['POST', '/api/v1/olts/999999/onus/1/1/1/state', ['state' => 'disable']],
            ['DELETE', '/api/v1/olts/999999/onus/1/1/1', []],
            ['POST', '/api/v1/olts/999999/register/preview', []],
            ['POST', '/api/v1/olts/999999/register', []],
            ['POST', '/api/v1/olts/999999/onus/1/1/1/vlan', []],
            ['POST', '/api/v1/olts/999999/vlans', []],
            ['POST', '/api/v1/olts/999999/ports/gpon/1/1/vlan', []],
            ['POST', '/api/v1/olts/999999/config/save', []],
            ['POST', '/api/v1/olts/999999/telnet/token', []],
        ] as [$method, $uri, $payload]) {
            $this->freshRequest()
                ->withHeader('X-API-Key', $readOnly)
                ->json($method, $uri, $payload)
                ->assertStatus(403, "Read-only token must fail 403 before binding on {$method} {$uri}");
        }

        // Token tanpa penanda cakupan (malformed) gagal 403 bahkan di rute olt:read.
        $this->freshRequest()->withHeader('X-API-Key', $noScopeMarker)->getJson('/api/v1/olts')->assertStatus(403);
        $this->freshRequest()->withHeader('X-API-Key', $noScopeMarker)->getJson("/api/v1/olts/{$olt->id}")->assertStatus(403);

        // Token onu:rename boleh rename ONU di OLT-nya, tapi tidak boleh baca /olts atau reboot.
        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldReceive('setInfo')->once();
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        $this->freshRequest()
            ->withHeader('X-API-Key', $renameOnly)
            ->postJson("/api/v1/olts/{$olt->id}/onus/1/1/1/name", ['name' => 'Nama Baru'])
            ->assertOk()
            ->assertJsonPath('data.ok', true);

        $this->freshRequest()->withHeader('X-API-Key', $renameOnly)->getJson('/api/v1/olts')->assertStatus(403);
        $this->freshRequest()->withHeader('X-API-Key', $renameOnly)->postJson("/api/v1/olts/{$olt->id}/onus/1/1/1/reboot")->assertStatus(403);

        // Registrasi memakai izin onu:vlan (preview tanpa menyentuh perangkat).
        $this->freshRequest()
            ->withHeader('X-API-Key', $vlanOnly)
            ->postJson("/api/v1/olts/{$olt->id}/register/preview", [])
            ->assertStatus(422); // lolosi ability gate → sampai validasi form

        $this->freshRequest()
            ->withHeader('X-API-Key', $renameOnly)
            ->postJson("/api/v1/olts/{$olt->id}/register/preview", [])
            ->assertStatus(403);
    }

    public function test_olt_scope_filters_lists_blocks_foreign_olts_and_intersects_partner_scope(): void
    {
        $oltA = $this->seedOlt('OLT-ALPHA', '10.40.0.10', serial: 'ZTEGAAAA0001');
        $oltB = $this->seedOlt('OLT-BETA', '10.40.0.11', serial: 'ZTEGBBBB0002');
        $oltC = $this->seedOlt('OLT-GAMMA', '10.40.0.12', serial: 'ZTEGCCCC0003');

        $partner = User::factory()->partner()->create();
        $privateOlt = $this->seedOlt('OLT-PRIVATE-PARTNER', '10.40.0.99', ownerUserId: $partner->id, serial: 'ZTEGPRIV0009');
        $partner->partnerOlts()->sync([$oltA->id, $oltB->id]);

        $admin = User::factory()->admin()->create();

        // 1. Token admin ter-scope ke [oltA, privateOlt] → hanya lihat oltA; OLT privat partner tetap disembunyikan.
        $adminScoped = $admin->createToken(
            'admin-scoped',
            ApiAbilities::forToken([ApiAbilities::OLT_READ, ApiAbilities::ONU_RENAME], [$oltA->id, $privateOlt->id]),
        )->plainTextToken;

        $this->freshRequest()
            ->withHeader('X-API-Key', $adminScoped)
            ->getJson('/api/v1/olts')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $oltA->id);

        $this->freshRequest()
            ->withHeader('X-API-Key', $adminScoped)
            ->getJson('/api/v1/onus')
            ->assertOk()
            ->assertJsonPath('meta.total', 1)
            ->assertJsonPath('data.0.olt_id', $oltA->id);

        // Parameter query ?olt_id=oltB tak boleh membocorkan ONU milik oltB.
        $this->freshRequest()
            ->withHeader('X-API-Key', $adminScoped)
            ->getJson("/api/v1/onus?olt_id={$oltB->id}")
            ->assertOk()
            ->assertJsonPath('meta.total', 0);

        $this->freshRequest()->withHeader('X-API-Key', $adminScoped)->getJson("/api/v1/olts/{$oltB->id}")->assertStatus(404);
        $this->freshRequest()->withHeader('X-API-Key', $adminScoped)->getJson("/api/v1/olts/{$privateOlt->id}")->assertStatus(404);
        $this->freshRequest()->withHeader('X-API-Key', $adminScoped)->postJson("/api/v1/olts/{$oltB->id}/onus/1/1/1/name", ['name' => 'X'])->assertStatus(404);

        // 2. Token admin dengan olt-scope:restricted dan 0 OLT → tak lihat OLT/ONU apa pun (fail-closed).
        $adminNone = $admin->createToken(
            'admin-none',
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [], false),
        )->plainTextToken;

        $this->freshRequest()->withHeader('X-API-Key', $adminNone)->getJson('/api/v1/olts')->assertOk()->assertJsonCount(0, 'data');
        $this->freshRequest()->withHeader('X-API-Key', $adminNone)->getJson('/api/v1/onus')->assertOk()->assertJsonPath('meta.total', 0);
        $this->freshRequest()->withHeader('X-API-Key', $adminNone)->getJson("/api/v1/olts/{$oltA->id}")->assertStatus(404);

        // 3. Partner (assigned [oltA, oltB] + owns privateOlt) dengan token ter-scope [oltB, oltC]
        //    → irisan ketat HANYA oltB (oltA ditolak token, oltC ditolak PartnerOltScope).
        $partnerScoped = $partner->createToken(
            'partner-scoped',
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [$oltB->id, $oltC->id]),
        )->plainTextToken;

        $this->freshRequest()
            ->withHeader('X-API-Key', $partnerScoped)
            ->getJson('/api/v1/olts')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $oltB->id);

        $this->freshRequest()->withHeader('X-API-Key', $partnerScoped)->getJson("/api/v1/olts/{$oltA->id}")->assertStatus(404);
        $this->freshRequest()->withHeader('X-API-Key', $partnerScoped)->getJson("/api/v1/olts/{$oltC->id}")->assertStatus(404);
        $this->freshRequest()->withHeader('X-API-Key', $partnerScoped)->getJson("/api/v1/olts/{$privateOlt->id}")->assertStatus(404);

        // Penugasan pivot partner di database tidak berubah (cek raw DB tanpa global scope).
        $this->assertEqualsCanonicalizing(
            [$oltA->id, $oltB->id],
            DB::table('olt_user')->where('user_id', $partner->id)->pluck('snmp_olt_id')->map(fn ($id) => (int) $id)->all(),
        );

        // 4. Partner dengan token olt-scope:all tetap tunduk pada PartnerOltScope (oltC tetap 404).
        $partnerAll = $partner->createToken(
            'partner-all',
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [], true),
        )->plainTextToken;

        $this->freshRequest()->withHeader('X-API-Key', $partnerAll)->getJson("/api/v1/olts/{$oltA->id}")->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $partnerAll)->getJson("/api/v1/olts/{$privateOlt->id}")->assertOk();
        $this->freshRequest()->withHeader('X-API-Key', $partnerAll)->getJson("/api/v1/olts/{$oltC->id}")->assertStatus(404);

        // 5. Operator dengan penugasan eksplisit [oltA] + token [oltA, oltB] → hanya lihat oltA.
        $operator = User::factory()->create();
        $operator->partnerOlts()->sync([$oltA->id]);
        $operatorScoped = $operator->createToken(
            'op-scoped',
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [$oltA->id, $oltB->id]),
        )->plainTextToken;

        $this->freshRequest()
            ->withHeader('X-API-Key', $operatorScoped)
            ->getJson('/api/v1/olts')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $oltA->id);

        $this->freshRequest()->withHeader('X-API-Key', $operatorScoped)->getJson("/api/v1/olts/{$oltB->id}")->assertStatus(404);
    }

    public function test_demo_user_with_x_api_key_remains_read_only_and_demo_isolated(): void
    {
        $realOlt = $this->seedOlt('OLT-REAL', '10.40.0.2', demo: false);
        $demoOlt = $this->seedOlt('OLT-DEMO', '10.40.0.7', demo: true);

        $demo = User::factory()->demo()->create();
        $demoKey = $demo->createToken(
            'demo-key',
            ApiAbilities::forToken([ApiAbilities::OLT_READ, ApiAbilities::ONU_RENAME], [$realOlt->id, $demoOlt->id]),
        )->plainTextToken;

        $this->freshRequest()
            ->withHeader('X-API-Key', $demoKey)
            ->getJson('/api/v1/olts')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.id', $demoOlt->id);

        $this->freshRequest()
            ->withHeader('X-API-Key', $demoKey)
            ->postJson("/api/v1/olts/{$demoOlt->id}/onus/1/1/1/name", ['name' => 'Hack'])
            ->assertStatus(403);
    }

    public function test_telnet_token_endpoint_requires_ability_respects_scope_and_binds_ticket(): void
    {
        $oltA = $this->seedOlt('OLT-A', '10.40.0.10');
        $oltB = $this->seedOlt('OLT-B', '10.40.0.11');
        $admin = User::factory()->admin()->create();

        $telnetKey = $admin->createToken(
            'telnet-a',
            ApiAbilities::forToken([ApiAbilities::OLT_TELNET], [$oltA->id]),
        )->plainTextToken;

        $readKey = $admin->createToken(
            'read-a',
            ApiAbilities::forToken([ApiAbilities::OLT_READ], [$oltA->id]),
        )->plainTextToken;

        // Tanpa ability olt:telnet → 403.
        $this->freshRequest()
            ->withHeader('X-API-Key', $readKey)
            ->postJson("/api/v1/olts/{$oltA->id}/telnet/token")
            ->assertStatus(403);

        // OLT di luar cakupan token → 404.
        $this->freshRequest()
            ->withHeader('X-API-Key', $telnetKey)
            ->postJson("/api/v1/olts/{$oltB->id}/telnet/token")
            ->assertStatus(404);

        // OLT dalam cakupan → terbitkan tiket sekali-pakai terikat tepat ke (user, oltA).
        $res = $this->freshRequest()
            ->withHeader('X-API-Key', $telnetKey)
            ->postJson("/api/v1/olts/{$oltA->id}/telnet/token")
            ->assertOk()
            ->assertJsonStructure(['token', 'ws_url', 'expires_in']);

        $verified = TelnetTicket::verify((string) $res->json('token'));
        $this->assertNotNull($verified);
        $this->assertSame($admin->id, $verified['u']);
        $this->assertSame($oltA->id, $verified['o']);

        // Partner tetap diblokir 403 pada OLT global yang hanya di-assign (canAccessOltSecrets).
        $partner = User::factory()->partner()->create();
        $partner->partnerOlts()->sync([$oltA->id]);
        $partnerTelnet = $partner->createToken(
            'partner-telnet',
            ApiAbilities::forToken([ApiAbilities::OLT_TELNET], [$oltA->id]),
        )->plainTextToken;

        $this->freshRequest()
            ->withHeader('X-API-Key', $partnerTelnet)
            ->postJson("/api/v1/olts/{$oltA->id}/telnet/token")
            ->assertStatus(403);
    }

    public function test_rate_limiters_scope_api_per_token_and_cli_write_per_olt_and_user(): void
    {
        Cache::flush();
        $oltA = $this->seedOlt('OLT-A', '10.40.0.10');
        $oltB = $this->seedOlt('OLT-B', '10.40.0.11');
        $admin = User::factory()->admin()->create();

        $tokenOne = $admin->createToken('one', ApiAbilities::forToken([ApiAbilities::OLT_READ, ApiAbilities::ONU_CONTROL], [], true));
        $tokenTwo = $admin->createToken('two', ApiAbilities::forToken([ApiAbilities::OLT_READ, ApiAbilities::ONU_CONTROL], [], true));

        // 1. Limiter `api` menggunakan kunci per-token (`token:<id>`): dua token milik user sama terpisah.
        $apiLimiter = RateLimiter::limiter('api');
        $this->assertNotNull($apiLimiter);

        $reqOne = Request::create('/api/v1/olts', 'GET');
        $reqOne->setUserResolver(fn () => (clone $admin)->withAccessToken($tokenOne->accessToken));
        $reqTwo = Request::create('/api/v1/olts', 'GET');
        $reqTwo->setUserResolver(fn () => (clone $admin)->withAccessToken($tokenTwo->accessToken));
        $reqUserOnly = Request::create('/api/v1/olts', 'GET');
        $reqUserOnly->setUserResolver(fn () => (clone $admin)->withAccessToken(new TransientToken));
        $reqGuest = Request::create('/api/v1/public/status', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.5']);

        $this->assertSame('token:'.$tokenOne->accessToken->id, $apiLimiter($reqOne)->key);
        $this->assertSame('token:'.$tokenTwo->accessToken->id, $apiLimiter($reqTwo)->key);
        $this->assertSame('user:'.$admin->id, $apiLimiter($reqUserOnly)->key);
        $this->assertSame('ip:198.51.100.5', $apiLimiter($reqGuest)->key);

        // 2. Limiter `olt-cli-write` mengunci per OLT+user (30/menit): menghabiskan kuota OLT A
        //    memblokir token lain milik user sama di OLT A (429), namun OLT B tetap lolos.
        $mock = Mockery::mock(ZteRemoteOnuService::class);
        $mock->shouldReceive('reboot')->times(31)->andReturn(['ok' => true, 'error' => null]);
        $this->app->instance(ZteRemoteOnuService::class, $mock);

        for ($i = 0; $i < 30; $i++) {
            $this->freshRequest()
                ->withHeader('X-API-Key', $tokenOne->plainTextToken)
                ->postJson("/api/v1/olts/{$oltA->id}/onus/1/1/1/reboot")
                ->assertOk();
        }

        // Token kedua milik user yang sama pada OLT A kena 429.
        $this->freshRequest()
            ->withHeader('X-API-Key', $tokenTwo->plainTextToken)
            ->postJson("/api/v1/olts/{$oltA->id}/onus/1/1/1/reboot")
            ->assertStatus(429);

        // OLT B tetap mendapat kuota sendiri.
        $this->freshRequest()
            ->withHeader('X-API-Key', $tokenTwo->plainTextToken)
            ->postJson("/api/v1/olts/{$oltB->id}/onus/1/1/1/reboot")
            ->assertOk();
    }
}
