import os
def handler():
    name = request.args.get('name')
    safe = "status"
    os.system(safe)
