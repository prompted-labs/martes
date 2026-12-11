def drop(iri):
    STORE.update(f"DROP GRAPH <{iri}>")


def query(store):
    return store.query("SELECT ?s WHERE { ?s ?p ?o }")
