"""Named state errors (design T-4 "Named errors": ``EngineBusy``, ``StoreUnavailable``).

Each error carries a fixed snake_case ``reason_code`` and a fixed message. Messages never embed
a path, a value or any input: C-23 reduces an exception to its type and ``reason_code`` anyway
(T-8 "Exceptions"), and the fixed text keeps every other reader equally safe.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "DataDirectoryUnsafe",
    "EngineBusy",
    "PublicationRetracted",
    "RunTransitionRefused",
    "SchemaMismatch",
    "StateError",
    "StateMigrationRefused",
    "StoreUnavailable",
]

_DATA_DIR_MESSAGES: Final = {
    "data_dir_not_absolute": "the data directory path must be absolute",
    "data_dir_parent_missing": "the data directory's parent is not a directory",
    "data_dir_not_directory": "the data directory path is not a directory",
    "data_dir_symlink": "the data directory path is a symbolic link",
    "data_dir_owner": "the data directory is not owned by the engine's user",
    "data_dir_mode": "the data directory is accessible to group or others (must be mode 0700)",
    "data_file_unsafe": "a state file in the data directory is not a private regular file",
}


class StateError(Exception):
    """Base of the state errors. ``reason_code`` names the failure; messages are fixed."""

    reason_code: str = "state_error"


class DataDirectoryUnsafe(StateError):
    """The data directory or a state file in it breaks the access rule (T-5: mode 0700, owned)."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _DATA_DIR_MESSAGES:
            raise ValueError("unknown data directory reason code")
        super().__init__(_DATA_DIR_MESSAGES[reason_code])
        self.reason_code = reason_code


class EngineBusy(StateError):
    """Another engine process holds the data-directory lock (exit 5 at the CLI)."""

    reason_code = "engine_busy"

    def __init__(self) -> None:
        super().__init__("another engine process holds the data-directory lock")


class StoreUnavailable(StateError):
    """A store cannot be opened or does not behave as the design requires (``store`` names it)."""

    reason_code = "store_unavailable"

    def __init__(self, store: str) -> None:
        super().__init__("a store is unavailable")
        self.store = store


class PublicationRetracted(StateError):
    """A retraction row covers the DOI; admission is refused before any request (exit 2).

    The retraction gate raises it, and the CLI table maps it by class name. Subclassing
    ``StateError`` keeps it substitutable for any caller that catches the state error base.
    """

    exit_code: Final[int] = 2
    reason_code = "retracted"

    def __init__(self) -> None:
        super().__init__("the publication is retracted")


_RUN_TRANSITION_MESSAGES: Final = {
    "run_exists": "a run row with this run id exists",
    "run_unknown": "no run row has this run id",
    "run_finished": "the run row is already finished",
    "field_already_set": "this run row field was already set",
}


class RunTransitionRefused(StateError):
    """A run row move that the row's rules refuse (the row is unchanged)."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _RUN_TRANSITION_MESSAGES:
            raise ValueError("unknown run transition reason code")
        super().__init__(_RUN_TRANSITION_MESSAGES[reason_code])
        self.reason_code = reason_code


class SchemaMismatch(StateError):
    """A component's recorded schema version is not the version this code builds."""

    reason_code = "schema_version_mismatch"

    def __init__(self, component: str) -> None:
        super().__init__("a stored schema version does not match this code")
        self.component = component


_STATE_MIGRATION_MESSAGES: Final = {
    "schema_version_unrecognised": "a stored schema version has no migration to this code",
    "migration_backup_unwritable": "the pre-migration backup could not be written",
    "migration_control_missing": "a migrated table is missing a trigger or index",
}


class StateMigrationRefused(StateError):
    """A state migration refused before it could rebuild a table (exit 6 at the CLI).

    Closed reason codes, each a fixed message: an unrecognised recorded version, a backup that
    cannot be written, or a trigger/index missing after the rebuild. Unlike ``SchemaMismatch``
    (the generic path, still exit 70), this carries the migration's own name so a configuration
    fault on the only path that protects prior evidence is not read as an internal error.
    """

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _STATE_MIGRATION_MESSAGES:
            raise ValueError("unknown state migration reason code")
        super().__init__(_STATE_MIGRATION_MESSAGES[reason_code])
        self.reason_code = reason_code
