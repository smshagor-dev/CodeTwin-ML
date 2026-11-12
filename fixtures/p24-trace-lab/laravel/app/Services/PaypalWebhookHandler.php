<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class PaypalWebhookHandler
{
    public function process(array $payload): void
    {
        DB::table('payments')->where('order_id', $payload['id'])->update(['status' => 'settled']);
    }
}
