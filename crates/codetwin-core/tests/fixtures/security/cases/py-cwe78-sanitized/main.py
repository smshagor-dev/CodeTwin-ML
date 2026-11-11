import os, shlex
def handler():
    name = request.args.get('name')
    os.system(shlex.quote(name))
