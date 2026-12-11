from martes.audit import register_kind_extension

KIND = "test_overlay_active"
KIND2 = "test_tag_repointed"


def a():
    register_kind_extension("x")


def b(w):
    w.extend_audit_kinds(["z"])
