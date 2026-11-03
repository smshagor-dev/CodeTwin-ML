<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Services\RefundService;

class RefundAdminController extends Controller
{
    public function __construct(private RefundService $refunds)
    {
    }

    public function approve(string $refund)
    {
        // Deliberate defect: no role or policy check before a privileged write.
        $this->refunds->approve($refund);
        return response()->noContent();
    }
}
