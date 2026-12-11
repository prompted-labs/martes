"""The one admin-client error. Its message is fixed text: never a tag name, digest or body."""

from __future__ import annotations

__all__ = ["AdminRefused"]


class AdminRefused(Exception):
    """The admin client, its session gate, its guard or its transport refused an operation.

    ``reason_code`` is the stable snake_case name of the failed check. Nothing was sent to the
    daemon for the refused operation (a transport refusal is raised before the inner transport
    is called), except where the refusal *is* the daemon's answer: then ``http_status`` holds the
    daemon's status code and ``error_class`` a closed code for its error body
    (``admin.daemon_errors``). Both are ``None`` for every refusal the client made itself.

    ``leftover_tag`` is set when the refusal came at or after a copy was sent (plan S-52b: "on a
    failure after a copy, report the leftover test name"): the temporary name that may now exist
    on the daemon and must be cleaned up or reported to the driver. It is a test name, a plain
    attribute, never part of the message.
    """

    def __init__(
        self,
        reason_code: str,
        *,
        http_status: int | None = None,
        error_class: str | None = None,
        leftover_tag: str | None = None,
    ) -> None:
        super().__init__("the test admin client refused this operation")
        self.reason_code = reason_code
        self.http_status = http_status
        self.error_class = error_class
        self.leftover_tag = leftover_tag

    def with_leftover(self, tag_name: str) -> AdminRefused:
        """This refusal, carrying ``tag_name`` as the leftover test name (kept if already set)."""
        return AdminRefused(
            self.reason_code,
            http_status=self.http_status,
            error_class=self.error_class,
            leftover_tag=self.leftover_tag or tag_name,
        )
