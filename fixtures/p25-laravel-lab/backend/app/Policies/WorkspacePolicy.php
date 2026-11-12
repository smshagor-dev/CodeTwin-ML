<?php

namespace App\Policies;

use App\Models\User;
use App\Models\Workspace;

class WorkspacePolicy
{
    public function use(User $user, Workspace $workspace): bool
    {
        return $workspace->tenant_id === $user->tenant_id && $workspace->owner_id === $user->id;
    }
}
