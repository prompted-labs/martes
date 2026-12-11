def a(w, name):
    label = "hello " + "world"
    joined = "".join(["a", "b"])
    path = "file" + "." + "txt"
    other = "test_" + name
    return getattr(w, "name"), label, joined, path, other
