def handler():
    path = request.args.get('path')
    return open(path).read()
