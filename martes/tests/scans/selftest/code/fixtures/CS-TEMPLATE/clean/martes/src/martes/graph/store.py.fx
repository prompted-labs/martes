def query(store, template):
    return store.query(template.text)


def drop(iri):
    validate_graph_iri(iri)
    STORE.update(f"DROP GRAPH <{iri}>")
