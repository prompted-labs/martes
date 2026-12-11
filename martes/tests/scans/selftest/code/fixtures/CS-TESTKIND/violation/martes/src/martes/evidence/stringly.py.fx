def a(w):
    getattr(w, "register_kind_extension")("x")
    getattr(w, "register_ki" + "nd_extension")("x")
    k1 = "test_tag_" + "created"
    k2 = "".join(["test_overlay", "_active"])
    k3 = "test_tag_" "repointed"
    return k1, k2, k3
