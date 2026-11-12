<?php

namespace App\Http\Controllers;

use App\Services\HandlerResolver;
use Illuminate\Http\Request;

class WebhookController extends Controller
{
    public function __construct(private HandlerResolver $resolver)
    {
    }

    public function handle(Request $request, string $provider)
    {
        // The concrete handler is chosen at runtime; static tracing must not guess it.
        $handler = $this->resolver->resolve($provider);
        $handler->process($request->all());
        return response()->noContent();
    }
}
