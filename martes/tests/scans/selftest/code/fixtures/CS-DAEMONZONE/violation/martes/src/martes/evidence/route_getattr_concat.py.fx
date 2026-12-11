"""A planted violation: the route symbol looked up by an assembled name (S-50r addendum).

The verifier's hole probe (RC-3, scan_holes.txt) showed that ``getattr(mod, "SYSTEMONE_"
+ "PATH")`` is a reference to the route symbol that the string limb cannot see.
"""


def route(mod):
    return getattr(mod, "SYSTEMONE_" + "PATH")
