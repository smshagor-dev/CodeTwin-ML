<?php

namespace App\Http\Controllers;

use App\Services\CashbackService;
use Illuminate\Http\Request;

class CashbackController extends Controller
{
    public function __construct(private CashbackService $cashback)
    {
    }

    public function claim(Request $request)
    {
        $orderId = $request->input('order_id');
        $reward = $this->cashback->processClaim($request->user()->id, $orderId);
        return response()->json(['reward' => $reward]);
    }
}
