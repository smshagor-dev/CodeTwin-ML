<?php

namespace App\Http\Controllers;

use App\Services\EntitlementService;
use App\Services\ExportService;
use Illuminate\Http\Request;

class ExportController extends Controller
{
    public function __construct(
        private EntitlementService $entitlements,
        private ExportService $exports,
    ) {
    }

    public function create(Request $request)
    {
        $this->entitlements->assertCanExport($request->user()->tenant_id);
        $id = $this->exports->start($request->user()->tenant_id);
        return response()->json(['id' => $id]);
    }
}
