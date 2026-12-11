"""Verifier-owned M1 verification tests (S-70-h5; G1-a9 §C.4; D17 §5).

These modules are the verifier's own surfacing checks, authored at ``S-70-h5`` and never by the
builder whose change they judge (AC-9: the QA agent owns the verdict, the sink supplies the
change). They prove the S-70 judge's decision preservation and refusal behaviour (Tests G and H)
and re-derive the orphan path's load-bearing refusals independently of the builder's matrix.
"""
