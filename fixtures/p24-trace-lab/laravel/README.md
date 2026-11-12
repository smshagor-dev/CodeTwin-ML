# P2.4 Laravel-style trace fixture

Static source fixture for interprocedural tracing tests. It is never executed. Each route
carries one deliberate, synthetic defect:

| Route | Defect |
|---|---|
| `POST /api/cashback/claim` | wallet credited without comparing the payment status (via an interface) |
| `POST /internal/admin/refunds/{refund}/approve` | privileged write with no role or policy check |
| `PUT /api/orders/{order}` | write keyed only by id on a tenant-scoped table |
| `POST /api/exports` | quota check delegated to a separate service (correct) |
| `POST /api/webhooks/{provider}` | handler chosen at runtime (unresolved dynamic dispatch) |
