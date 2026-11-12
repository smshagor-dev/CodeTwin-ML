<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Workspace extends Model
{
    protected $guarded = ['id'];

    protected $casts = ['owner_id' => 'integer', 'quota_limit' => 'integer'];
}
