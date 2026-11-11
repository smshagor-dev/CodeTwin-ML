def handler():
    name = request.args.get('name')
    run_cmd(name)
