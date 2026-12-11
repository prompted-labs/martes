"""The test-only ``ServiceOverlay`` for PT-0's echo leg (CP-D0 § 1; plan S-12b). Test code only:
the engine image never holds it (S-10), and no product module imports it (S-11)."""

from proving.overlay.overlay import (
    ECHO_HOST,
    ECHO_METHODS,
    ECHO_PATH,
    ECHO_SERVICE_ID,
    TEST_OVERLAY_ACTIVE,
    TEST_OVERLAY_ACTIVE_KIND,
    Resolver,
    ServiceOverlay,
    overlay_writer,
)

__all__ = [
    "ECHO_HOST",
    "ECHO_METHODS",
    "ECHO_PATH",
    "ECHO_SERVICE_ID",
    "TEST_OVERLAY_ACTIVE",
    "TEST_OVERLAY_ACTIVE_KIND",
    "Resolver",
    "ServiceOverlay",
    "overlay_writer",
]
