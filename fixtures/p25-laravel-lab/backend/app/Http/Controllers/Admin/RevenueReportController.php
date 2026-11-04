<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Repositories\PaymentRepository;
use Illuminate\Http\Request;

class RevenueReportController extends Controller
{
    public function show(Request $request, PaymentRepository $payments)
    {
        return ['tenant_id' => $request->user()->tenant_id, 'settled_cents' => $payments->settledRevenue($request->user()->tenant_id)];
    }
}
