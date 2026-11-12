# P2.4 layered remediation lab

Loopback-only synthetic app whose security defects live several calls below the HTTP
route, so CodeTwin must trace route -> controller -> service -> repository -> SQL to find
them. Standard library only (sqlite in memory). Never use real credentials or data.

    python -B server.py --port 0
    python -B -m unittest -q        # the project's own regression tests

| Route | Layers | Deliberate defect |
|---|---|---|
| `POST /cashback` | `app.claim_cashback` -> `CashbackController.claim` -> `CashbackService.process_claim` -> `WalletRepository.credit_reward` | credits without a settled payment and without a duplicate guard |
| `POST /admin/refunds/{refund_id}/approve` | `app.approve_refund` -> `AdminController.approve_refund` -> `RefundService.approve` -> `RefundRepository.mark_approved` | no role check before a privileged write |

`router.py` mirrors the FastAPI/Flask `@app.post("/path")` decorator style so the route is
indexed like a real application route.
