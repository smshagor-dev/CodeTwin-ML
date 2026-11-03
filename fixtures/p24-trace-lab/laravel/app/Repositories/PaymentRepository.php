<?php

namespace App\Repositories;

use App\Contracts\PaymentGateway;
use Illuminate\Support\Facades\DB;

class PaymentRepository implements PaymentGateway
{
    public function getPaymentStatus(string $orderId): string
    {
        return DB::table('payments')->where('order_id', $orderId)->value('status');
    }
}
