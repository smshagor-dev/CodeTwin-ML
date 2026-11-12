<?php

namespace App\Http\Controllers;

use App\Repositories\OrderRepository;
use App\Services\PaymentService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class PaymentController extends Controller
{
    public function __construct(
        private OrderRepository $orders,
        private PaymentService $payments,
    ) {
    }

    public function pay(Request $request, string $reference)
    {
        $order = $this->orders->findByReference($reference);
        Gate::authorize('pay', $order);
        $payment = $this->payments->pay($order, (string) $request->input('method', 'sandbox-card'));

        return response()->json(['payment' => ['status' => $payment->status, 'provider_ref' => $payment->provider_ref]]);
    }
}
