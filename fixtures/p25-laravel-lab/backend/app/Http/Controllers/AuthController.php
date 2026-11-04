<?php

namespace App\Http\Controllers;

use App\Models\ApiToken;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class AuthController extends Controller
{
    public function login(Request $request)
    {
        $data = $request->validate(['email' => 'required|email', 'password' => 'required|string']);
        $user = User::where('email', $data['email'])->first();
        if (! $user || ! Hash::check($data['password'], $user->password)) {
            return response()->json(['error' => 'invalid credentials'], 401);
        }
        $token = Str::random(48);
        ApiToken::create(['user_id' => $user->id, 'token_hash' => hash('sha256', $token), 'expires_at' => now()->addHours(8)]);

        return response()->json(['token' => $token, 'user' => $this->present($user)]);
    }

    public function me(Request $request)
    {
        return ['user' => $this->present($request->user())];
    }

    private function present(User $user): array
    {
        return ['id' => $user->id, 'name' => $user->name, 'role' => $user->role, 'tenant_id' => $user->tenant_id];
    }
}
