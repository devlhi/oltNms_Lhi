<?php

namespace Tests\Feature\Api;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Support\ApiAbilities;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Log;
use Inertia\Testing\AssertableInertia as Assert;
use Laravel\Sanctum\PersonalAccessToken;
use Tests\TestCase;

class SettingsApiTokenTest extends TestCase
{
    use RefreshDatabase;

    private function makeOlt(string $name, string $ip, ?int $ownerId = null): SnmpOlt
    {
        $olt = SnmpOlt::create([
            'name' => $name, 'vendor' => 'ZTE C320', 'ip' => $ip, 'snmp_port' => 161,
            'snmp_read_community' => 'public', 'snmp_version' => 'v2c',
        ]);

        if ($ownerId !== null) {
            $olt->forceFill(['owner_user_id' => $ownerId])->save();
        }

        return $olt;
    }

    /** @return array<string, mixed> */
    private function payload(array $overrides = []): array
    {
        return array_merge([
            'name' => 'GoRadius',
            'preset' => 'goradius',
            'all_olts' => false,
            'olt_ids' => [],
        ], $overrides);
    }

    private function onlyToken(User $user): PersonalAccessToken
    {
        $this->assertSame(1, $user->tokens()->count());

        return $user->tokens()->firstOrFail();
    }

    public function test_admin_can_create_explicit_full_token_and_use_it(): void
    {
        $admin = User::factory()->admin()->create();

        $res = $this->actingAs($admin)->post(route('settings.api-tokens.store'), $this->payload([
            'name' => 'Web Billing',
            'preset' => 'full',
            'all_olts' => true,
        ]));

        $res->assertRedirect()->assertSessionHasNoErrors()->assertSessionHas('apiToken');
        $this->assertSame(['*'], $this->onlyToken($admin)->abilities);

        // Token plain-text hasil flash harus benar-benar bisa dipakai di API.
        $plain = session('apiToken');
        $this->withHeader('Authorization', "Bearer {$plain}")
            ->getJson('/api/v1/me')
            ->assertOk()
            ->assertJsonPath('data.id', $admin->id);
    }

    public function test_goradius_preset_scoped_to_selected_olts(): void
    {
        $admin = User::factory()->admin()->create();
        $a = $this->makeOlt('OLT-A', '10.50.0.1');
        $b = $this->makeOlt('OLT-B', '10.50.0.2');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'olt_ids' => [$b->id, $a->id],
                'expires_days' => 30,
            ]))
            ->assertRedirect()
            ->assertSessionHasNoErrors();

        $token = $this->onlyToken($admin);
        $this->assertSame(
            ApiAbilities::forToken(ApiAbilities::presets()['goradius'], [$a->id, $b->id]),
            $token->abilities,
        );
        $this->assertFalse(ApiAbilities::isWildcard($token));
        $this->assertFalse(ApiAbilities::allows($token, ApiAbilities::ONU_DELETE));
        $this->assertFalse(ApiAbilities::allows($token, ApiAbilities::OLT_TELNET));
        $this->assertFalse(ApiAbilities::allows($token, ApiAbilities::OLT_VLAN));
        $this->assertTrue(ApiAbilities::allows($token, ApiAbilities::ONU_VLAN));
        $this->assertSame([$a->id, $b->id], ApiAbilities::allowedOltIds($token));
        $this->assertNotNull($token->expires_at);
        $this->assertTrue($token->expires_at->between(now()->addDays(29), now()->addDays(31)));
    }

    public function test_scoped_preset_with_explicit_all_olts(): void
    {
        $admin = User::factory()->admin()->create();
        $this->makeOlt('OLT-A', '10.50.0.1');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'preset' => 'read_only',
                'all_olts' => true,
            ]))
            ->assertSessionHasNoErrors();

        $token = $this->onlyToken($admin);
        $this->assertSame([ApiAbilities::OLT_READ, ApiAbilities::OLT_SCOPE_ALL], $token->abilities);
        $this->assertNull(ApiAbilities::allowedOltIds($token));
        $this->assertNull($token->expires_at);
    }

    public function test_custom_permissions_are_explicit_and_reject_wildcard_or_unknown(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'preset' => 'custom',
                'permissions' => ['*'],
                'olt_ids' => [$olt->id],
            ]))
            ->assertSessionHasErrors('permissions.0');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'preset' => 'custom',
                'permissions' => ['olt:admin'],
                'olt_ids' => [$olt->id],
            ]))
            ->assertSessionHasErrors('permissions.0');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'preset' => 'custom',
                'permissions' => [],
                'olt_ids' => [$olt->id],
            ]))
            ->assertSessionHasErrors('permissions');

        $this->assertSame(0, $admin->tokens()->count());

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload([
                'preset' => 'custom',
                'permissions' => [ApiAbilities::OLT_READ, ApiAbilities::ONU_DELETE],
                'olt_ids' => [$olt->id],
            ]))
            ->assertSessionHasNoErrors();

        $token = $this->onlyToken($admin);
        $this->assertTrue(ApiAbilities::allows($token, ApiAbilities::ONU_DELETE));
        $this->assertFalse(ApiAbilities::allows($token, ApiAbilities::ONU_RENAME));
    }

    public function test_missing_or_conflicting_scope_never_defaults_to_wildcard(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');
        $store = route('settings.api-tokens.store');

        // Klien lama yang hanya mengirim nama → ditolak (bukan token penuh diam-diam).
        $this->actingAs($admin)->post($store, ['name' => 'legacy'])
            ->assertSessionHasErrors(['preset', 'all_olts']);

        // Tanpa OLT & tanpa centang semua.
        $this->actingAs($admin)->post($store, $this->payload())
            ->assertSessionHasErrors('olt_ids');

        // Pilih OLT sekaligus semua OLT.
        $this->actingAs($admin)->post($store, $this->payload(['all_olts' => true, 'olt_ids' => [$olt->id]]))
            ->assertSessionHasErrors('olt_ids');

        // Preset penuh tanpa centang semua OLT / dengan daftar OLT.
        $this->actingAs($admin)->post($store, $this->payload(['preset' => 'full', 'olt_ids' => [$olt->id]]))
            ->assertSessionHasErrors();
        $this->actingAs($admin)->post($store, $this->payload(['preset' => 'full']))
            ->assertSessionHasErrors();

        $this->assertSame(0, $admin->tokens()->count());
        $this->assertSame(0, PersonalAccessToken::query()->count());
    }

    public function test_expiry_bounds_and_unknown_preset_are_validated(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');
        $store = route('settings.api-tokens.store');

        foreach ([0, 3651, 'abc'] as $days) {
            $this->actingAs($admin)
                ->post($store, $this->payload(['olt_ids' => [$olt->id], 'expires_days' => $days]))
                ->assertSessionHasErrors('expires_days');
        }

        $this->actingAs($admin)
            ->post($store, $this->payload(['preset' => 'root', 'olt_ids' => [$olt->id]]))
            ->assertSessionHasErrors('preset');

        $this->actingAs($admin)
            ->post($store, $this->payload(['olt_ids' => [$olt->id], 'expires_days' => 3650]))
            ->assertSessionHasNoErrors();
    }

    public function test_olt_ids_must_be_visible_to_the_user(): void
    {
        $partner = User::factory()->partner()->create();
        $admin = User::factory()->admin()->create();
        $assigned = $this->makeOlt('OLT-ASSIGNED', '10.50.0.1');
        $unassigned = $this->makeOlt('OLT-OTHER', '10.50.0.2');
        $private = $this->makeOlt('OLT-PRIVATE', '10.50.0.3', $partner->id);
        $partner->partnerOlts()->sync([$assigned->id]);

        // Admin tak melihat OLT privat partner → tak bisa menyelipkannya ke token.
        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload(['olt_ids' => [$private->id]]))
            ->assertSessionHasErrors('olt_ids.0');

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload(['olt_ids' => [999999]]))
            ->assertSessionHasErrors('olt_ids.0');

        $this->assertSame(0, PersonalAccessToken::query()->count());

        // Partner tidak bisa mengelola token (rute admin-only), terlepas dari OLT pilihan.
        $this->actingAs($partner)
            ->post(route('settings.api-tokens.store'), $this->payload(['olt_ids' => [$assigned->id]]))
            ->assertForbidden();
        $this->actingAs($partner)
            ->post(route('settings.api-tokens.store'), $this->payload(['olt_ids' => [$unassigned->id]]))
            ->assertForbidden();
    }

    public function test_settings_page_lists_token_metadata_without_secrets(): void
    {
        $this->withoutVite();
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');

        $legacy = $admin->createToken('Legacy full');
        $scoped = $admin->createToken(
            'Scoped',
            ApiAbilities::forToken(ApiAbilities::presets()['goradius'], [$olt->id]),
            now()->addDays(10),
        );

        $this->actingAs($admin)
            ->get(route('settings.edit'))
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/Index')
                ->where('api.default_preset', 'goradius')
                ->where('api.permissions', ApiAbilities::permissions())
                ->where('api.presets.goradius', ApiAbilities::presets()['goradius'])
                ->where('api.max_expires_days', 3650)
                ->where('api.olts', fn ($olts) => collect($olts)->pluck('id')->all() === [$olt->id])
                ->where('api.new_token', null)
                ->where('api.tokens', function ($tokens) use ($legacy, $scoped, $olt) {
                    $byId = collect($tokens)->keyBy('id');
                    $l = $byId[$legacy->accessToken->id];
                    $s = $byId[$scoped->accessToken->id];

                    return $l['is_wildcard'] === true
                        && $l['olt_scope_mode'] === 'wildcard'
                        && $l['expires_at'] === null
                        && $s['is_wildcard'] === false
                        && $s['olt_scope_mode'] === 'restricted'
                        && $s['olt_ids'] === [$olt->id]
                        && $s['olts'][0]['name'] === 'OLT-A'
                        && $s['abilities'] === ApiAbilities::presets()['goradius']
                        && is_string($s['expires_at'])
                        && $s['is_expired'] === false
                        && collect($tokens)->every(fn ($t) => ! array_key_exists('token', $t));
                }));
    }

    public function test_plaintext_token_is_never_written_to_logs(): void
    {
        $admin = User::factory()->admin()->create();
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');
        $logged = [];
        Log::listen(function ($event) use (&$logged) {
            $logged[] = $event->message.json_encode($event->context);
        });

        $this->actingAs($admin)
            ->post(route('settings.api-tokens.store'), $this->payload(['olt_ids' => [$olt->id]]))
            ->assertSessionHasNoErrors();

        $plain = (string) session('apiToken');
        $this->assertNotSame('', $plain);
        $secret = explode('|', $plain, 2)[1];
        foreach ($logged as $line) {
            $this->assertStringNotContainsString($secret, $line);
        }
        // Hanya hash yang tersimpan di DB.
        $this->assertNotSame($secret, $this->onlyToken($admin)->token);
    }

    public function test_admin_can_revoke_token(): void
    {
        $admin = User::factory()->admin()->create();
        $token = $admin->createToken('temp');
        $id = $token->accessToken->id;

        $this->actingAs($admin)
            ->delete(route('settings.api-tokens.destroy', $id))
            ->assertRedirect();

        $this->assertSame(0, $admin->tokens()->count());
    }

    public function test_non_admin_cannot_manage_tokens(): void
    {
        $operator = User::factory()->create(); // default role operator

        $this->actingAs($operator)
            ->post(route('settings.api-tokens.store'), $this->payload(['preset' => 'full', 'all_olts' => true]))
            ->assertForbidden();

        $this->assertSame(0, PersonalAccessToken::query()->count());
    }

    public function test_cli_requires_explicit_olt_scope(): void
    {
        $admin = User::factory()->admin()->create(['email' => 'cli@example.test']);

        $this->artisan('api:token', ['email' => 'cli@example.test'])
            ->expectsOutputToContain('--olts=')
            ->assertFailed();

        $this->assertSame(0, $admin->tokens()->count());
    }

    public function test_cli_default_read_only_scoped_token(): void
    {
        $admin = User::factory()->admin()->create(['email' => 'cli@example.test']);
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');

        $this->artisan('api:token', ['email' => 'cli@example.test', '--olts' => (string) $olt->id, '--name' => 'Reader'])
            ->assertSuccessful();

        $token = $this->onlyToken($admin);
        $this->assertSame('Reader', $token->name);
        $this->assertSame(ApiAbilities::forToken([ApiAbilities::OLT_READ], [$olt->id]), $token->abilities);
        $this->assertNull($token->expires_at);
    }

    public function test_cli_preset_permissions_and_expiry(): void
    {
        $admin = User::factory()->admin()->create(['email' => 'cli@example.test']);

        $this->artisan('api:token', [
            'email' => 'cli@example.test',
            '--preset' => 'goradius',
            '--all-olts' => true,
            '--expires-days' => '7',
        ])->assertSuccessful();

        $token = $this->onlyToken($admin);
        $this->assertSame(ApiAbilities::forToken(ApiAbilities::presets()['goradius'], [], true), $token->abilities);
        $this->assertTrue($token->expires_at->between(now()->addDays(6), now()->addDays(8)));
        $token->delete();

        $this->artisan('api:token', [
            'email' => 'cli@example.test',
            '--permissions' => 'olt:read,onu:rename',
            '--all-olts' => true,
        ])->assertSuccessful();
        $this->assertSame(
            [ApiAbilities::OLT_READ, ApiAbilities::ONU_RENAME, ApiAbilities::OLT_SCOPE_ALL],
            $this->onlyToken($admin)->abilities,
        );
    }

    public function test_cli_rejects_invalid_combinations(): void
    {
        $admin = User::factory()->admin()->create(['email' => 'cli@example.test']);
        $olt = $this->makeOlt('OLT-A', '10.50.0.1');
        $base = ['email' => 'cli@example.test'];

        $cases = [
            ['--full' => true],
            ['--full' => true, '--olts' => (string) $olt->id],
            ['--preset' => 'full', '--olts' => (string) $olt->id],
            ['--preset' => 'full'],
            ['--olts' => (string) $olt->id, '--all-olts' => true],
            ['--permissions' => '*', '--all-olts' => true],
            ['--permissions' => 'olt:root', '--all-olts' => true],
            ['--preset' => 'nope', '--all-olts' => true],
            ['--preset' => 'read_only', '--permissions' => 'olt:read', '--all-olts' => true],
            ['--olts' => 'abc'],
            ['--olts' => '999999'],
            ['--all-olts' => true, '--expires-days' => '0'],
            ['--all-olts' => true, '--expires-days' => '3651'],
        ];

        foreach ($cases as $options) {
            $this->artisan('api:token', $base + $options)->assertFailed();
        }

        $this->artisan('api:token', ['email' => 'missing@example.test', '--all-olts' => true])->assertFailed();

        $this->assertSame(0, $admin->tokens()->count());
    }

    public function test_cli_explicit_full_legacy_token(): void
    {
        $admin = User::factory()->admin()->create(['email' => 'cli@example.test']);

        $this->artisan('api:token', ['email' => 'cli@example.test', '--full' => true, '--all-olts' => true])
            ->assertSuccessful();

        $this->assertSame(['*'], $this->onlyToken($admin)->abilities);
    }

    public function test_cli_rejects_olts_invisible_to_partner(): void
    {
        $partner = User::factory()->partner()->create(['email' => 'partner@example.test']);
        $assigned = $this->makeOlt('OLT-ASSIGNED', '10.50.0.1');
        $other = $this->makeOlt('OLT-OTHER', '10.50.0.2');
        $partner->partnerOlts()->sync([$assigned->id]);

        $this->artisan('api:token', ['email' => 'partner@example.test', '--olts' => (string) $other->id])
            ->assertFailed();
        $this->assertSame(0, $partner->tokens()->count());

        $this->artisan('api:token', ['email' => 'partner@example.test', '--olts' => (string) $assigned->id])
            ->assertSuccessful();
        $this->assertSame([$assigned->id], ApiAbilities::allowedOltIds($this->onlyToken($partner)));
        // Console tidak ikut terautentikasi sebagai partner setelah perintah selesai.
        $this->assertNull(auth()->user());
    }
}
