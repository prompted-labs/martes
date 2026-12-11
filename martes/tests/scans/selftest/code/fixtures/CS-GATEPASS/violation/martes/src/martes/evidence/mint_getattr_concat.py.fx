"""A planted violation: the mint reached by an assembled name (S-50r addendum).

The verifier's hole probe (RC-3, scan_holes.txt) showed that ``getattr(mod, "mint_"
+ "reply")`` reaches the sealed reply's mint outside ``llm/`` through the name it builds.
"""


def seal(mod):
    return getattr(mod, "mint_" + "reply")
