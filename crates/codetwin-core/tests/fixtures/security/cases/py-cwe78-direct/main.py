import os
def handler():
    name = request.args.get('name')
    os.system('echo ' + name)
