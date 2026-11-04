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
        // Both the standard and the express path require the order's owner.
        Gate::authorize('update', $order);
        $refunds->request($request->user(), $order);

        return response()->json(['status' => 'requested', 'express' => $request->boolean('express')], 201);
    }
}
