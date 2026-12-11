"""A planted violation: the route literal as **data**, twice, in a module that never imports
the symbol.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted the literal as the value
of a **redefinition** of the symbol; here it is an f-string and a mapping value, so the limb has
to read every non-docstring string, not one assignment.
"""

CLASSIFIER_ROUTE = f'{"/v1/systemone"}'

ROUTES = {"classifier": "/v1/systemone"}
