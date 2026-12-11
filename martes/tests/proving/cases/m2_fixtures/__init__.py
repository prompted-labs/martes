"""M2 verifier fixtures (plan S-98v/S-98w): loopback servers and scripted collaborators.

Nothing here contacts a network, a daemon or a provider. The one server is a loopback
``https`` fixture; its TLS trust is injected below the transport through the same test seam
``tests/unit/egress/egress_tls.py`` already uses (a loopback network backend plus a throwaway
CA trusted into the inner pool's verified context). Verification and the hostname check stay
on; the product has no switch for any of it.
"""
