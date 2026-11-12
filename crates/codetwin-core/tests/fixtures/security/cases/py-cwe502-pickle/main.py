import pickle
def handler():
    blob = request.data
    return pickle.loads(blob)
