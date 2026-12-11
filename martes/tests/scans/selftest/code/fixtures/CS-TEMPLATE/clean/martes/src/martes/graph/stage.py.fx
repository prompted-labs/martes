def run(store):
    return store.query_template("provenance_chain", publication_id="pub_" + "a" * 32)
