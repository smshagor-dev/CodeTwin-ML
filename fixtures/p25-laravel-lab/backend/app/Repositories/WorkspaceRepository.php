<?php

namespace App\Repositories;

use App\Models\User;
use App\Models\Workspace;
use Illuminate\Support\Facades\DB;

class WorkspaceRepository
{
    public function create(User $owner, string $reference): Workspace
    {
        return Workspace::create([
            'reference' => $reference,
            'tenant_id' => $owner->tenant_id,
            'owner_id' => $owner->id,
            'plan' => 'free',
            'quota_limit' => config('lab.free_quota'),
        ]);
    }

    public function findByReference(string $reference): Workspace
    {
        return Workspace::where('reference', $reference)->firstOrFail();
    }

    public function upgrade(Workspace $workspace, string $plan, string $paymentRef): void
    {
        DB::table('workspaces')->where('id', $workspace->id)->update(['plan' => $plan, 'quota_limit' => config('lab.pro_quota')]);
        DB::table('subscriptions')->insert([
            'workspace_id' => $workspace->id,
            'tenant_id' => $workspace->tenant_id,
            'plan' => $plan,
            'status' => 'active',
            'payment_ref' => $paymentRef,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    public function recordUsage(Workspace $workspace, string $route): void
    {
        DB::table('usage_records')->insert([
            'workspace_id' => $workspace->id,
            'tenant_id' => $workspace->tenant_id,
            'route' => $route,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    public function usageCount(Workspace $workspace): int
    {
        return DB::table('usage_records')->where('workspace_id', $workspace->id)->count();
    }

    public function recordExport(Workspace $workspace, string $format): void
    {
        DB::table('exports')->insert([
            'workspace_id' => $workspace->id,
            'tenant_id' => $workspace->tenant_id,
            'format' => $format,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }
}
