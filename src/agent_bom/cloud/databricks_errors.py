"""Lazy SDK error boundaries and typed Databricks inventory read outcomes."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from requests.exceptions import RequestException

from .collection_errors import COLLECTION_ERRORS, CollectionStatus
from .databricks_connection import databricks_read_status, databricks_read_warning, discovery_error_hint


def databricks_read_errors() -> tuple[type[Exception], ...]:
    """Keep optional SDK/transport imports lazy; never catch arbitrary defects."""
    errors: tuple[type[Exception], ...] = COLLECTION_ERRORS + (RequestException,)
    try:
        from databricks.sdk.errors import DatabricksError
    except ImportError:
        pass
    else:
        errors += (DatabricksError,)
    return errors


@dataclass
class InventoryRead:
    records: list[Any]
    warnings: list[str]
    status: CollectionStatus


def read_inventory(resource: str, read: Callable[[], Iterable[Any]]) -> InventoryRead:
    """Keep earlier pages and distinguish a successful empty read from failure."""
    records: list[Any] = []
    try:
        for record in read():
            records.append(record)
    except databricks_read_errors() as exc:
        warning = f"{databricks_read_warning(resource, exc)} {discovery_error_hint(exc)}"
        return InventoryRead(records, [warning], databricks_read_status(exc))
    return InventoryRead(records, [], CollectionStatus.COMPLETE if records else CollectionStatus.EMPTY)
