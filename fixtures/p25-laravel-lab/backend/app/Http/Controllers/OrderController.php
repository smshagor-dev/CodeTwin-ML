<?php

namespace App\Http\Controllers;

use App\Models\Order;
use App\Repositories\OrderRepository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class OrderController extends Controller
{
    public function __construct(private OrderRepository $orders)
    {
    }

    public function index(Request $request)
    {
        return ['orders' => Order::where('user_id', $request->user()->id)->orderBy('id')->get(['reference', 'sku', 'status', 'amount_cents'])];
    }

    public function store(Request $request)
    {
        $data = $request->validate([
            'reference' => 'required|string|max:128|unique:orders,reference',
            'sku' => 'required|string|in:SKU-BASIC,SKU-PRO',
            'tenant' => 'required|string',
        ]);
        if ($data['tenant'] !== $request->user()->tenant_id) {
            abort(403);
        }
        $order = $this->orders->create($request->user(), $data['reference'], $data['sku']);

        return response()->json(['order' => $this->present($order)], 201);
    }

    public function show(Request $request, string $reference)
    {
        $order = $this->orders->findByReference($reference);
        // Deliberate defect: no ownership or tenant check before returning the order.

        return ['order' => $this->present($order)];
    }

    public function updateNote(Request $request, string $reference)
    {
        $order = $this->orders->findByReference($reference);
        if ($order->tenant_id !== $request->user()->tenant_id) {
            abort(403);
        }
        // Deliberate defect: the tenant is checked, but not the order's owner.
        $note = $request->validate(['note' => 'nullable|string|max:200'])['note'] ?? 'synthetic note';
        $this->orders->updateNote($order, $note);

        return ['ok' => true];
    }

    public function cancel(Request $request, string $reference)
    {
        $order = $this->orders->findByReference($reference);
        Gate::authorize('update', $order);
        $this->orders->cancel($order);

        return ['ok' => true];
    }

    private function present(Order $order): array
    {
        return $order->only(['reference', 'tenant_id', 'sku', 'status', 'amount_cents', 'note']);
    }
}
