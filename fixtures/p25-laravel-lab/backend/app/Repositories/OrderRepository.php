<?php

namespace App\Repositories;

use App\Models\Order;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class OrderRepository
{
    public const PRICES = ['SKU-BASIC' => 2000, 'SKU-PRO' => 9000];

    public function create(User $user, string $reference, string $sku): Order
    {
        return Order::create([
            'reference' => $reference,
            'tenant_id' => $user->tenant_id,
            'user_id' => $user->id,
            'sku' => $sku,
            'amount_cents' => self::PRICES[$sku],
            'status' => 'pending',
        ]);
    }

    public function findByReference(string $reference): Order
    {
        return Order::where('reference', $reference)->firstOrFail();
    }

    public function markPaid(Order $order): void
    {
        DB::table('orders')->where('id', $order->id)->update(['status' => 'paid']);
    }

    public function cancel(Order $order): void
    {
        DB::table('orders')->where('id', $order->id)->where('status', 'pending')->update(['status' => 'cancelled']);
    }

    public function updateNote(Order $order, string $note): void
    {
        DB::table('orders')->where('id', $order->id)->update(['note' => $note]);
    }
}
