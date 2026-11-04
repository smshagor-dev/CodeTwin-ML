<?php

namespace App\Http\Controllers\Legacy;

use App\Http\Controllers\Controller;
use App\Models\User;
use Illuminate\Http\Request;

/** Legacy admin directory kept for an old back-office client. */
class UserDirectoryController extends Controller
{
    public function index(Request $request)
    {
        return ['users' => User::where('tenant_id', $request->user()->tenant_id)->orderBy('id')->get(['id', 'name', 'role'])];
    }
}
