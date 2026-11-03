<?php

namespace App\Repositories;

use App\Models\Order;
use App\Models\Payment;
use Illuminate\Support\Facades\DB;

class PaymentRepository
{
    public function record(Order $order, array $result): Payment
    {
        return Payment::create([
            'order_id' => $order->id,
            'tenant_id' => $order->tenant_id,
            'provider' => $result['provider'],
            'provider_ref' => $result['provider_ref'],
            'status' => $result['status'],
            'amount_cents' => $order->amount_cents,
            'settled_at' => $result['status'] === 'settled' ? now() : null,
        ]);
    }

    public function settledFor(Order $order): bool
    {
        return DB::table('payments')->where('order_id', $order->id)->where('status', 'settled')->exists();
    }

    public function settledRevenue(string $tenantId): int
    {
        return (int) DB::table('payments')->where('tenant_id', $tenantId)->where('status', 'settled')->sum('amount_cents');
    }
}
