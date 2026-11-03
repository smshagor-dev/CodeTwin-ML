<?php

namespace App\Http\Controllers;

use App\Services\OrderService;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function __construct(private OrderService $orders)
    {
    }

    public function update(Request $request, string $order)
    {
        $this->orders->rename($order, $request->input('label'));
        return response()->noContent();
    }
}
