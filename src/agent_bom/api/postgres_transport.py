"""TCP failure detection for pooled PostgreSQL sessions."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from threading import BoundedSemaphore, Lock
from typing import Any
from urllib.parse import parse_qs, urlsplit
from weakref import WeakKeyDictionary

_DEFAULTS = {
    "keepalives_idle": 10,
    "keepalives_interval": 3,
    "keepalives_count": 3,
    "tcp_user_timeout": 15000,
}


def connection_options(url: str, timeout: int, password: str | None) -> dict[str, object]:
    """Probe silent peers and bound unacknowledged writes on supporting kernels.

    A connect timeout only affects new connections. Do not override explicit
    libpq settings, including zero values or service-file configuration.
    """
    options = parse_qs(urlsplit(url).query, keep_blank_values=True)
    kwargs: dict[str, object] = {}
    if "service" not in options:
        kwargs.update({key: value for key, value in _DEFAULTS.items() if key not in options})
    if timeout > 0:
        kwargs["connect_timeout"] = timeout
    if password is not None:
        kwargs["password"] = password
    return kwargs


def postgres_operational_errors() -> tuple[type[Exception], ...]:
    try:
        from psycopg import OperationalError
    except ImportError:
        return ()
    return (OperationalError,)


@contextmanager
def prepared_connection(pool: Any, setup: Callable[..., None], *, repeatable_read: bool) -> Iterator[Any]:
    """Replace a connection lost between checkout and tenant setup, once.

    Pool acquisition errors keep their own timeout. Once control passes to
    the caller, statement and commit failures must propagate without replay.
    """
    for attempt in range(2):
        connection = None
        ready = False
        try:
            with pool.connection() as connection:
                setup(connection, repeatable_read=repeatable_read)
                ready = True
                yield connection
            return
        except (ConnectionError,) + postgres_operational_errors():
            if ready or attempt or getattr(connection, "broken", False) is not True:
                raise


_import_lock = Lock()
_import_slots: WeakKeyDictionary[Any, BoundedSemaphore] = WeakKeyDictionary()


@contextmanager
def graph_import_slot(pool: Any) -> Iterator[None]:
    """Queue bulk writers before checkout. Keep room for live reads and audit."""
    size = getattr(pool, "max_size", None)
    if not isinstance(size, int):
        yield
        return
    with _import_lock:
        slots = _import_slots.get(pool)
        if slots is None:
            slots = _import_slots[pool] = BoundedSemaphore(max(1, size // 2))
    if not slots.acquire(timeout=120):
        raise TimeoutError("Graph import capacity unavailable")
    try:
        yield
    finally:
        slots.release()
