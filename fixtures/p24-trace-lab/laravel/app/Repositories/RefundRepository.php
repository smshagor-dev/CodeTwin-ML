<?php

namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class RefundRepository
{
    public function markApproved(string $refundId): void
    {
        DB::table('refunds')->where('id', $refundId)->update(['status' => 'approved']);
    }
}
