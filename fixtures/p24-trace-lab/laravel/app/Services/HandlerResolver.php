<?php

namespace App\Services;

class HandlerResolver
{
    public function resolve(string $provider)
    {
        return app('webhook.' . $provider);
    }
}
