<?php

namespace App\Services;

use App\Models\Workspace;
use Illuminate\Support\Facades\DB;

class EntitlementService
{
    public const FEATURES = ['exports' => 'pro'];

    public function allows(Workspace $workspace, string $feature): bool
    {
        return DB::table('subscriptions')
            ->where('workspace_id', $workspace->id)
            ->where('status', 'active')
            ->where('plan', self::FEATURES[$feature])
            ->exists();
    }
}
