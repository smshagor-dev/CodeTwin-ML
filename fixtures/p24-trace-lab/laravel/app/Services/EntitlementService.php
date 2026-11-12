<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class EntitlementService
{
    public function assertCanExport(string $tenantId): void
    {
        $plan = DB::table('subscriptions')->where('tenant_id', $tenantId)->value('plan');
        $used = DB::table('exports')->where('tenant_id', $tenantId)->count();
        if ($plan !== 'pro' && $used >= 3) {
            abort(402, 'export quota exceeded');
        }
    }
}
