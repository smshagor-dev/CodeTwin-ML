<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Services\RefundService;
use Illuminate\Http\Request;

class RefundApprovalController extends Controller
{
    public function approve(Request $request, string $reference, RefundService $refunds)
    {
        $refunds->approve($request->user(), $reference);

        return ['status' => 'approved'];
    }
}
