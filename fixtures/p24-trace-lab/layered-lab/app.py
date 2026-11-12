"""HTTP routes. Each handler delegates to a controller in another module."""
from controllers.admin_controller import admin_controller
from controllers.cashback_controller import cashback_controller
from router import Router

app = Router()


@app.post("/pay")
def pay(ctx):
    return cashback_controller.pay(ctx)


@app.post("/cashback")
def claim_cashback(ctx):
    return cashback_controller.claim(ctx)


@app.get("/state")
def state(ctx):
    return cashback_controller.state(ctx)


@app.post("/admin/refunds/{refund_id}/approve")
def approve_refund(ctx):
    return admin_controller.approve_refund(ctx)
