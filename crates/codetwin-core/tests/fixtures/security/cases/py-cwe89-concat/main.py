def handler(cur):
    name = request.args.get('name')
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
