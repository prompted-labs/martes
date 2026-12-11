def mk(run_id, ident):
    rec = dict(fetch_run_id=run_id)
    cite = f"db:{ident}"
    prefix = "db:"
    return rec, cite, prefix
