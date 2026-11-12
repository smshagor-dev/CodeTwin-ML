<?php

namespace App\Http\Controllers\Lab;

use App\Http\Controllers\Controller;
use Illuminate\Support\Facades\DB;

/** Test-only synthetic state oracle. Registered only when APP_ENV=lab. */
class LabStateController extends Controller
{
    public function order(string $reference)
    {
        $order = DB::table('orders')->where('reference', $reference)->first();
        if (! $order) {
            return ['phase' => 'created', 'exists' => false, 'settled' => false, 'cancelled' => false,
                'cashback_credits' => 0, 'refund_status' => 'none', 'refund_credits' => 0, 'note_sha256' => null];
        }
        $settled = DB::table('payments')->where('order_id', $order->id)->where('status', 'settled')->exists();
        $credits = fn (string $kind) => DB::table('wallet_entries')->where('order_id', $order->id)->where('kind', $kind)->count();
        $refund = DB::table('refunds')->where('order_id', $order->id)->orderByDesc('id')->value('status') ?? 'none';
        $phase = match (true) {
            $refund === 'approved' => 'refund_approved',
            $refund === 'requested' => 'refund_requested',
            $credits('cashback') > 0 => 'rewarded',
            $order->status === 'cancelled' => 'cancelled',
            $settled => 'paid',
            default => 'ordered',
        };

        return ['phase' => $phase, 'exists' => true, 'settled' => $settled, 'cancelled' => $order->status === 'cancelled',
            'cashback_credits' => $credits('cashback'), 'refund_status' => $refund, 'refund_credits' => $credits('refund'),
            'note_sha256' => $order->note === null ? null : hash('sha256', $order->note)];
    }

    public function workspace(string $reference)
    {
        $workspace = DB::table('workspaces')->where('reference', $reference)->first();
        if (! $workspace) {
            return ['phase' => 'created', 'exists' => false, 'plan' => 'none', 'entitled_exports' => false, 'exports' => 0,
                'usage' => 0, 'quota_limit' => config('lab.free_quota')];
        }
        $exports = DB::table('exports')->where('workspace_id', $workspace->id)->count();
        $entitled = DB::table('subscriptions')->where('workspace_id', $workspace->id)->where('status', 'active')->where('plan', 'pro')->exists();

        return ['phase' => $exports > 0 ? 'exported' : $workspace->plan, 'exists' => true, 'plan' => $workspace->plan,
            'entitled_exports' => $entitled, 'exports' => $exports,
            'usage' => DB::table('usage_records')->where('workspace_id', $workspace->id)->count(),
            'quota_limit' => (int) $workspace->quota_limit];
    }
}
