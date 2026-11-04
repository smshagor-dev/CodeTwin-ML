<?php

namespace App\Http\Controllers;

use App\Repositories\OrderRepository;
use App\Services\RefundService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class RefundController extends Controller
{
    public function store(Request $request, string $reference, OrderRepository $orders, RefundService $refunds)
    {
        $order = $orders->findByReference($reference);
        if ($request->boolean('express')) {
            // Deliberate defect: the express path requests the refund without the ownership
            // check that guards the standard path below.
            $refunds->request($request->user(), $order);

            return response()->json(['status' => 'requested', 'express' => true], 201);
        }
        Gate::authorize('update', $order);
        $refunds->request($request->user(), $order);

        return response()->json(['status' => 'requested'], 201);
    }
}
