<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class StripeWebhookHandler
{
    public function process(array $payload): void
    {
        DB::table('payments')->where('order_id', $payload['order'])->update(['status' => 'settled']);
    }
}
