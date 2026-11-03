<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class ExportService
{
    public function start(string $tenantId): int
    {
        return DB::table('exports')->insertGetId(['tenant_id' => $tenantId]);
    }
}
