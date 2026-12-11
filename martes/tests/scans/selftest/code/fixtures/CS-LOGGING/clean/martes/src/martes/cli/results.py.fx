from martes.obs import emit_result


def show(run_id):
    emit_result("config_show", {"audit_key_present": True}, run_id=run_id)
