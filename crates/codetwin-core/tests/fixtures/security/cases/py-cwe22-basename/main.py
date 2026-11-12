import os
def handler():
    path = request.args.get('path')
    return open(os.path.basename(path)).read()
