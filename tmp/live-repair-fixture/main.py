import os
from flask import request

def handler():
    name = request.args.get('name')
    os.system('echo ' + name)
    filename = request.args.get('file')
    return open('/tmp/' + filename).read()
