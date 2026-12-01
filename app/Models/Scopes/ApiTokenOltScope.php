<?php

namespace App\Models\Scopes;

use App\Models\SnmpOlt;
use App\Models\User;
use App\Support\ApiAbilities;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Scope;
use Laravel\Sanctum\TransientToken;

/**
 * Menegakkan cakupan OLT milik API token (fail-closed) dan mengiriskannya (AND)
 * dengan {@see PartnerOltScope}.
 *
 * - Sesi web (`currentAccessToken() === null` atau {@see TransientToken}) tidak dibatasi.
 * - Token `*` atau `olt-scope:all` tidak menambah filter (tetap tunduk pada PartnerOltScope).
 * - Token `olt-scope:restricted` membatasi query hanya ke `olt:<id>` miliknya (kosong → `[0]`).
 * - Token terbatas tanpa penanda cakupan sah → `[0]` (fail-closed).
 */
class ApiTokenOltScope implements Scope
{
    public function apply(Builder $builder, Model $model): void
    {
        $user = auth()->user();
        if (! $user instanceof User) {
            return;
        }

        self::applyForUser($builder, $model, $user);
    }

    public static function applyForUser(Builder $builder, Model $model, User $user): void
    {
        $token = $user->currentAccessToken();

        // Sesi first-party (web / TransientToken) atau actingAs tanpa token tak dibatasi scope token.
        if ($token === null || $token instanceof TransientToken) {
            return;
        }

        $allowedOltIds = ApiAbilities::allowedOltIds($token);
        if ($allowedOltIds === null) {
            return;
        }

        $column = $model instanceof SnmpOlt ? 'id' : 'snmp_olt_id';

        // [0] = sentinel fail-closed saat token tidak mengizinkan OLT mana pun.
        $builder->whereIn($model->getTable().'.'.$column, $allowedOltIds ?: [0]);
    }
}
