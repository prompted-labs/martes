def query(store, text):
    return store.query(f"SELECT ?s WHERE {{ {text} }}")
