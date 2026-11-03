"""Synthetic cashback business logic. The defect is in code so a real patch can fix it."""


def new_state():
    return {"phase": "created", "paid": False, "credits": 0}


def pay(state):
    if state["phase"] != "created":
        return 409
    state.update(paid=True, phase="settled")
    return 200


def cashback(state):
    # Deliberate defect: cashback is credited without checking settlement or prior credit.
    state.update(credits=state["credits"] + 1, phase="rewarded")
    return 200
