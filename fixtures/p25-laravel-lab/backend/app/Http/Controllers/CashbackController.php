<?php

namespace App\Http\Controllers;

use App\Services\CashbackService;
use Illuminate\Http\Request;

class CashbackController extends Controller
{
    public function store(Request $request, string $reference, CashbackService $cashback)
    {
        $entry = $cashback->claim($request->user(), $reference);

        return response()->json(['credited_cents' => $entry->amount_cents]);
    }
}
