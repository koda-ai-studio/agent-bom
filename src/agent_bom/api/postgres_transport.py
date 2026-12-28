"""TCP failure detection for pooled PostgreSQL sessions."""

from urllib.parse import parse_qs, urlsplit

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
