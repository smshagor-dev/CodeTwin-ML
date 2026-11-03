<?php

namespace App\Repositories;

use App\Models\Order;
use App\Models\Refund;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class RefundRepository
{
    public function open(Order $order, User $requester): Refund
    {
        return Refund::create([
            'order_id' => $order->id,
            'tenant_id' => $order->tenant_id,
            'requested_by' => $requester->id,
            'status' => 'requested',
            'amount_cents' => $order->amount_cents,
        ]);
    }

    public function hasAny(Order $order): bool
    {
        return DB::table('refunds')->where('order_id', $order->id)->exists();
    }

    public function pendingFor(Order $order): Refund
    {
        return Refund::where('order_id', $order->id)->where('status', 'requested')->firstOrFail();
    }

    public function approve(Refund $refund, User $approver): void
    {
        DB::table('refunds')->where('id', $refund->id)->update(['status' => 'approved', 'approved_by' => $approver->id]);
    }
}
