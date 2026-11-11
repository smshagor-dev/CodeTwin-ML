def handler():
    expr = request.args.get('expr')
    return eval(expr)
