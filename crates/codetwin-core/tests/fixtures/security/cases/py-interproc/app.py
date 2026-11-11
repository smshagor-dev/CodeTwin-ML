import lib
def handler():
    name = request.args.get('name')
    lib.run_cmd(name)
