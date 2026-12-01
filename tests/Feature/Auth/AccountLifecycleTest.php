<?php

namespace Tests\Feature\Auth;

use App\Models\FcmDeviceToken;
use App\Models\SnmpOlt;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Laravel\Sanctum\PersonalAccessToken;
use Tests\TestCase;

class AccountLifecycleTest extends TestCase
{
    use RefreshDatabase;

    protected function beforeRefreshingDatabase(): void
    {
        // Fail before RefreshDatabase can run any migrations against another DB.
        $this->assertSame('testing', $this->app->environment());
        $this->assertSame('sqlite', config('database.default'));
        $this->assertSame(':memory:', config('database.connections.sqlite.database'));
    }

    protected function setUp(): void
    {
        parent::setUp();

        Http::preventStrayRequests();
        Notification::fake();
    }

    public function test_password_reset_revokes_all_api_tokens_and_linked_and_legacy_push_registrations(): void
    {
        $user = User::factory()->create();
        $other = User::factory()->create();
        $bearers = $this->deviceSessions($user);
        $otherBearers = $this->deviceSessions($other);
        $rememberToken = $user->getRememberToken();
        $oldHash = $user->password;

        $this->post(route('password.store'), [
            'email' => $user->email,
            'token' => Password::createToken($user),
            'password' => 'reset-password-new',
            'password_confirmation' => 'reset-password-new',
        ])->assertSessionHasNoErrors()->assertRedirect(route('login'));

        $this->assertTrue(Hash::check('reset-password-new', $user->refresh()->password));
        $this->assertNotSame($rememberToken, $user->getRememberToken());
        $this->assertDevicesRevoked($user, $bearers);
        $this->assertDevicesPresent($other, $otherBearers);

        // A browser that authenticated with the previous hash must sign in again.
        $this->actingAs($user)->withSession(['password_hash_web' => $oldHash])
            ->get(route('profile.edit'))->assertRedirect(route('login'));
        $this->assertGuest('web');
    }

    public function test_password_update_revokes_api_tokens_but_keeps_only_the_changing_browser_current(): void
    {
        $user = User::factory()->create();
        $other = User::factory()->create();
        $bearers = $this->deviceSessions($user);
        $otherBearers = $this->deviceSessions($other);
        $oldHash = $user->password;
        $rememberToken = $user->getRememberToken();

        $this->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect();

        $this->from('/profile')->put(route('password.update'), [
            'current_password' => 'password',
            'password' => 'updated-password-new',
            'password_confirmation' => 'updated-password-new',
        ])->assertSessionHasNoErrors()->assertRedirect('/profile');

        $this->assertTrue(Hash::check('updated-password-new', $user->refresh()->password));
        $this->assertNotSame($rememberToken, $user->getRememberToken());
        $this->assertCurrentBrowserStillAuthenticated($user);

        // Model an independent browser whose session still contains the old hash.
        $this->actingAs($user->fresh())->withSession(['password_hash_web' => $oldHash])
            ->get(route('profile.edit'))->assertRedirect(route('login'));
        $this->assertGuest('web');

        $this->assertDevicesRevoked($user, $bearers);
        $this->assertDevicesPresent($other, $otherBearers);
    }

    public function test_admin_password_change_revokes_only_the_target_users_tokens_and_old_browser(): void
    {
        $admin = User::factory()->admin()->create();
        $user = User::factory()->partner()->create();
        $bearers = $this->deviceSessions($user);
        $adminBearers = $this->deviceSessions($admin);
        $adminHash = $admin->password;
        $oldHash = $user->password;

        $this->actingAs($admin)->from('/users')->put(route('users.update', $user), [
            'name' => $user->name,
            'email' => $user->email,
            'role' => $user->role->value,
            'password' => 'admin-assigned-password',
        ])->assertSessionHasNoErrors()->assertRedirect('/users');

        $this->assertTrue(Hash::check('admin-assigned-password', $user->refresh()->password));
        $this->assertTrue($user->isPartner());
        $this->assertSame($adminHash, $admin->fresh()->password);
        $this->assertDevicesRevoked($user, $bearers);
        $this->assertDevicesPresent($admin, $adminBearers);

        $this->actingAs($user)->withSession(['password_hash_web' => $oldHash])
            ->get(route('profile.edit'))->assertRedirect(route('login'));
        $this->assertGuest('web');
    }

    public function test_admin_can_change_own_password_without_losing_current_browser_session(): void
    {
        $admin = User::factory()->admin()->create();
        $bearers = $this->deviceSessions($admin);

        $this->post('/login', ['email' => $admin->email, 'password' => 'password'])->assertRedirect();

        $this->from('/users')->put(route('users.update', $admin), [
            'name' => $admin->name,
            'email' => $admin->email,
            'role' => 'admin',
            'password' => 'admin-self-password-new',
        ])->assertSessionHasNoErrors()->assertRedirect('/users');

        $this->assertTrue(Hash::check('admin-self-password-new', $admin->refresh()->password));
        $this->assertTrue($admin->isAdmin());
        $this->assertCurrentBrowserStillAuthenticated($admin);
        $this->assertDevicesRevoked($admin, $bearers);
    }

    public function test_sanctum_request_followed_by_web_request_does_not_call_session_methods_on_token_guard(): void
    {
        $user = User::factory()->partner()->create();

        $this->actingAs($user, 'sanctum')->getJson('/api/v1/me')->assertOk();
        $this->assertSame('sanctum', Auth::getDefaultDriver());

        // Mirrors a mixed-guard client without changing its selected guard to hide the bug.
        $this->actingAs($user)->get(route('profile.edit'))->assertOk();
        $this->assertNull(session('password_hash_sanctum'));
    }

    public function test_sanctum_selection_does_not_bypass_a_stale_web_password_hash(): void
    {
        $user = User::factory()->partner()->create();
        $this->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect();
        $this->get(route('profile.edit'))->assertOk();
        $this->assertNotNull(session('password_hash_web'));

        $user->changePassword('changed-after-web-login');
        $this->app['auth']->forgetGuards();
        $this->actingAs($user->fresh(), 'sanctum')->getJson('/api/v1/me')->assertOk();
        $this->assertSame('sanctum', Auth::getDefaultDriver());

        $this->actingAs($user->fresh())->get(route('profile.edit'))->assertRedirect(route('login'));
        $this->assertGuest('web');
    }

    public function test_admin_update_without_password_preserves_credentials_and_device_sessions(): void
    {
        $admin = User::factory()->admin()->create();
        $user = User::factory()->create();
        $bearers = $this->deviceSessions($user);
        $hash = $user->password;
        $rememberToken = $user->getRememberToken();

        $this->actingAs($admin)->put(route('users.update', $user), [
            'name' => 'Updated display name',
            'email' => $user->email,
            'role' => $user->role->value,
            'password' => '',
        ])->assertSessionHasNoErrors()->assertRedirect();

        $this->assertSame($hash, $user->refresh()->password);
        $this->assertSame($rememberToken, $user->getRememberToken());
        $this->assertDevicesPresent($user, $bearers);
    }

    public function test_rejected_password_change_preserves_tokens_and_push_registrations(): void
    {
        $user = User::factory()->create();
        $bearers = $this->deviceSessions($user);
        $hash = $user->password;

        $this->actingAs($user)->put(route('password.update'), [
            'current_password' => 'incorrect-password',
            'password' => 'updated-password-new',
            'password_confirmation' => 'updated-password-new',
        ])->assertSessionHasErrors('current_password');

        $this->assertSame($hash, $user->fresh()->password);
        $this->assertDevicesPresent($user, $bearers);
    }

    public function test_rejected_password_reset_preserves_tokens_and_push_registrations(): void
    {
        $user = User::factory()->create();
        $bearers = $this->deviceSessions($user);
        $hash = $user->password;

        $this->post(route('password.store'), [
            'email' => $user->email,
            'token' => 'invalid-reset-token',
            'password' => 'reset-password-new',
            'password_confirmation' => 'reset-password-new',
        ])->assertSessionHasErrors('email');

        $this->assertSame($hash, $user->fresh()->password);
        $this->assertDevicesPresent($user, $bearers);
    }

    public function test_last_admin_cannot_delete_self_through_profile_or_user_management(): void
    {
        $admin = User::factory()->admin()->create();
        $bearers = $this->deviceSessions($admin);
        $olt = $this->privateOlt($admin, '192.0.2.10');
        $hash = $admin->password;

        $this->actingAs($admin)->from('/profile')->delete(route('profile.destroy'), [
            'password' => 'password',
        ])->assertRedirect('/profile')->assertSessionHas('error', __('flash.cant_delete_last_admin'));

        $this->assertAuthenticatedAs($admin);
        $this->assertTrue($admin->fresh()->isAdmin());
        $this->assertSame($hash, $admin->fresh()->password);
        $this->assertDatabaseHas('snmp_olts', ['id' => $olt->id, 'owner_user_id' => $admin->id]);

        $this->delete(route('users.destroy', $admin))
            ->assertRedirect()->assertSessionHas('error', __('flash.cant_delete_self'));
        $this->assertNotNull($admin->fresh());
        $this->assertDevicesPresent($admin, $bearers);
    }

    public function test_shared_last_admin_check_ignores_non_admin_accounts(): void
    {
        $admin = User::factory()->admin()->create();
        $operator = User::factory()->create();
        User::factory()->partner()->create();

        $this->assertTrue($admin->isLastAdmin());
        $this->assertFalse($operator->isLastAdmin());

        User::factory()->admin()->create();
        $this->assertFalse($admin->isLastAdmin());
    }

    public function test_ordinary_profile_deletion_cleans_tokens_push_pivots_and_private_olt_owner(): void
    {
        $user = User::factory()->partner()->create();
        $other = User::factory()->partner()->create();
        $bearers = $this->deviceSessions($user);
        $otherBearers = $this->deviceSessions($other);
        $olt = $this->privateOlt($user, '192.0.2.20');
        $otherOlt = $this->privateOlt($other, '192.0.2.21');

        $this->actingAs($user)->delete(route('profile.destroy'), [
            'password' => 'password',
        ])->assertSessionHasNoErrors()->assertRedirect('/');

        $this->assertGuest('web');
        $this->assertDeletionCleanup($user, $olt, $bearers);
        $this->assertDatabaseHas('snmp_olts', ['id' => $otherOlt->id, 'owner_user_id' => $other->id]);
        $this->assertDevicesPresent($other, $otherBearers);
    }

    public function test_admin_deletion_of_an_ordinary_account_uses_the_same_cleanup(): void
    {
        $admin = User::factory()->admin()->create();
        $user = User::factory()->partner()->create();
        $bearers = $this->deviceSessions($user);
        $adminBearers = $this->deviceSessions($admin);
        $olt = $this->privateOlt($user, '192.0.2.30');

        $this->actingAs($admin)->from('/users')->delete(route('users.destroy', $user))
            ->assertSessionHasNoErrors()->assertRedirect('/users')->assertSessionHas('success');

        $this->assertAuthenticatedAs($admin);
        $this->assertDeletionCleanup($user, $olt, $bearers);
        $this->assertDevicesPresent($admin, $adminBearers);
    }

    public function test_admin_may_delete_own_profile_when_another_admin_remains(): void
    {
        $admin = User::factory()->admin()->create();
        $remaining = User::factory()->admin()->create();
        $bearers = $this->deviceSessions($admin);
        $olt = $this->privateOlt($admin, '192.0.2.40');

        $this->actingAs($admin)->delete(route('profile.destroy'), ['password' => 'password'])
            ->assertSessionHasNoErrors()->assertRedirect('/');

        $this->assertGuest('web');
        $this->assertTrue($remaining->fresh()->isAdmin());
        $this->assertDeletionCleanup($admin, $olt, $bearers);
    }

    public function test_admin_can_delete_another_admin_when_one_remains(): void
    {
        $admin = User::factory()->admin()->create();
        $otherAdmin = User::factory()->admin()->create();
        $bearers = $this->deviceSessions($otherAdmin);
        $olt = $this->privateOlt($otherAdmin, '192.0.2.50');

        $this->actingAs($admin)->delete(route('users.destroy', $otherAdmin))
            ->assertSessionHasNoErrors()->assertRedirect()->assertSessionHas('success');

        $this->assertTrue($admin->fresh()->isAdmin());
        $this->assertDeletionCleanup($otherAdmin, $olt, $bearers);
    }

    public function test_rejected_profile_deletion_does_not_cleanup_the_account(): void
    {
        $user = User::factory()->partner()->create();
        $bearers = $this->deviceSessions($user);
        $olt = $this->privateOlt($user, '192.0.2.60');

        $this->actingAs($user)->delete(route('profile.destroy'), ['password' => 'wrong-password'])
            ->assertSessionHasErrors('password');

        $this->assertNotNull($user->fresh());
        $this->assertDatabaseHas('snmp_olts', ['id' => $olt->id, 'owner_user_id' => $user->id]);
        $this->assertDevicesPresent($user, $bearers);
    }

    /** @return list<string> */
    private function deviceSessions(User $user): array
    {
        $bearers = [];
        foreach (['phone', 'tablet'] as $device) {
            $token = $user->createToken($device);
            $bearers[] = $token->plainTextToken;
            FcmDeviceToken::create([
                'user_id' => $user->id,
                'personal_access_token_id' => $token->accessToken->id,
                'token' => 'fcm-'.$user->id.'-'.$device,
            ]);
        }

        FcmDeviceToken::create(['user_id' => $user->id, 'token' => 'legacy-fcm-'.$user->id]);

        return $bearers;
    }

    /** @param list<string> $bearers */
    private function assertDevicesRevoked(User $user, array $bearers): void
    {
        $this->assertSame(0, $user->tokens()->count());
        $this->assertDatabaseMissing('fcm_device_tokens', ['user_id' => $user->id]);

        // Exercise bearer auth alone, without a surviving browser login.
        $this->app['session.store']->flush();
        foreach ($bearers as $bearer) {
            $this->assertNull(PersonalAccessToken::findToken($bearer));
            $this->app['auth']->forgetGuards();
            $this->withToken($bearer)->getJson('/api/v1/me')->assertUnauthorized();
        }
        $this->withoutHeader('Authorization');
    }

    /** @param list<string> $bearers */
    private function assertDevicesPresent(User $user, array $bearers): void
    {
        $this->assertSame(2, $user->tokens()->count());
        $this->assertSame(3, FcmDeviceToken::query()->where('user_id', $user->id)->count());
        foreach ($bearers as $bearer) {
            $this->assertNotNull(PersonalAccessToken::findToken($bearer));
        }
    }

    private function assertCurrentBrowserStillAuthenticated(User $user): void
    {
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertSame(
            Auth::guard('web')->hashPasswordForCookie($user->getAuthPassword()),
            session('password_hash_web'),
        );

        // Reload authentication from session storage rather than the cached guard.
        $this->app['auth']->forgetGuards();
        $this->get(route('profile.edit'))->assertOk();
        $this->assertAuthenticatedAs($user, 'web');
    }

    private function privateOlt(User $user, string $ip): SnmpOlt
    {
        $olt = SnmpOlt::create([
            'name' => 'Lifecycle fixture '.$ip,
            'vendor' => 'ZTE C320',
            'ip' => $ip,
            'snmp_port' => 161,
            'snmp_read_community' => 'public',
            'snmp_version' => 'v2c',
        ]);
        $olt->forceFill(['owner_user_id' => $user->id])->save();
        $user->partnerOlts()->attach($olt->id);

        return $olt;
    }

    /** @param list<string> $bearers */
    private function assertDeletionCleanup(User $user, SnmpOlt $olt, array $bearers): void
    {
        $this->assertDatabaseMissing('users', ['id' => $user->id]);
        $this->assertDatabaseHas('snmp_olts', ['id' => $olt->id, 'owner_user_id' => null]);
        $this->assertDatabaseMissing('olt_user', ['user_id' => $user->id]);
        $this->assertDevicesRevoked($user, $bearers);
    }
}
