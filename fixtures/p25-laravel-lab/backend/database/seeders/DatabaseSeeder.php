<?php

namespace Database\Seeders;

use App\Models\ApiToken;
use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

/** Synthetic identities only. Tokens are stored as SHA-256 digests. */
class DatabaseSeeder extends Seeder
{
    public const IDENTITIES = [
        ['name' => 'Synthetic Alice', 'email' => 'alice@tenant-a.test', 'role' => 'user', 'tenant_id' => 'tenant-a', 'token' => 'synthetic-user-secret'],
        ['name' => 'Synthetic Bob', 'email' => 'bob@tenant-a.test', 'role' => 'user', 'tenant_id' => 'tenant-a', 'token' => 'synthetic-peer-secret'],
        ['name' => 'Synthetic Carol', 'email' => 'carol@tenant-b.test', 'role' => 'user', 'tenant_id' => 'tenant-b', 'token' => 'synthetic-other-secret'],
        ['name' => 'Synthetic Dana', 'email' => 'dana@tenant-a.test', 'role' => 'admin', 'tenant_id' => 'tenant-a', 'token' => 'synthetic-admin-secret'],
        ['name' => 'Synthetic Erin', 'email' => 'erin@tenant-a.test', 'role' => 'user', 'tenant_id' => 'tenant-a', 'token' => 'synthetic-delegate-secret', 'delegate_for' => 'alice@tenant-a.test'],
        ['name' => 'Synthetic Frank', 'email' => 'frank@tenant-b.test', 'role' => 'admin', 'tenant_id' => 'tenant-b', 'token' => 'synthetic-foreign-admin-secret'],
    ];

    public function run(): void
    {
        foreach (self::IDENTITIES as $identity) {
            $user = User::create([
                'name' => $identity['name'],
                'email' => $identity['email'],
                'password' => Hash::make('synthetic-password'),
                'role' => $identity['role'],
                'tenant_id' => $identity['tenant_id'],
                'delegate_for' => isset($identity['delegate_for'])
                    ? User::where('email', $identity['delegate_for'])->value('id')
                    : null,
            ]);
            ApiToken::create(['user_id' => $user->id, 'token_hash' => hash('sha256', $identity['token'])]);
        }
        // An expired session for Alice: it must never authenticate.
        ApiToken::create([
            'user_id' => User::where('email', 'alice@tenant-a.test')->value('id'),
            'token_hash' => hash('sha256', 'synthetic-expired-secret'),
            'expires_at' => now()->subHour(),
        ]);
    }
}
