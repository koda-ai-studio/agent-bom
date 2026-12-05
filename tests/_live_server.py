"""Start a real ``agent-bom serve`` process and cut a TCP dependency under it.

Shared by the live dependency-outage tests. :class:`TcpRelay` sits between the
server and a dependency (Postgres, an OIDC issuer): ``cut()`` closes the
listener and every open connection, as a network partition or a stopped
database does, and ``restore()`` listens again on the same port.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import httpx


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TcpRelay:
    def __init__(self, target_host: str, target_port: int) -> None:
        self.target = (target_host, target_port)
        self.port = free_port()
        self._lock = threading.Lock()
        self._sockets: set[socket.socket] = set()
        self._listener: socket.socket | None = None

    def restore(self) -> None:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.port))
        listener.listen(64)
        self._listener = listener
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    def cut(self) -> None:
        with self._lock:
            listener, self._listener = self._listener, None
            open_sockets, self._sockets = self._sockets, set()
        if listener is not None:
            listener.close()
        for sock in open_sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # Already closed by the peer: the cut only has to stop traffic.
                pass
            sock.close()

    def _accept(self, listener: socket.socket) -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            try:
                upstream = socket.create_connection(self.target, timeout=5)
            except OSError:
                client.close()
                continue
            with self._lock:
                if self._listener is not listener:
                    client.close()
                    upstream.close()
                    return
                self._sockets.update((client, upstream))
            for src, dst in ((client, upstream), (upstream, client)):
                threading.Thread(target=self._pump, args=(src, dst), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while data := src.recv(65536):
                dst.sendall(data)
        except OSError:
            # Either side went away (a cut, or the client closed): stop pumping.
            pass
        finally:
            for sock in (src, dst):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    # The other pump thread may have closed this socket first.
                    pass


def start_server(tmp_path: Path, name: str, env: dict[str, str]) -> tuple[subprocess.Popen[bytes], str, Path]:
    # free_port() releases the port before the server binds it, so a parallel
    # test can take it first; only that bind failure is retried on a new port.
    for attempt in range(3):
        started = _start_once(tmp_path, f"{name}-{attempt}" if attempt else name, env)
        if started is not None:
            return started
    raise AssertionError(f"{name}: no free port after 3 attempts")


def _start_once(tmp_path: Path, name: str, env: dict[str, str]) -> tuple[subprocess.Popen[bytes], str, Path] | None:
    port = free_port()
    state = tmp_path / name
    state.mkdir()
    # The suite's conftest enables anonymous access for in-process tests; a
    # live server under test runs with the production default instead.
    inherited = {k: v for k, v in os.environ.items() if k not in ("AGENT_BOM_ALLOW_UNAUTHENTICATED_API", "AGENT_BOM_NO_AUTH_ROLE")}
    full_env = {
        **inherited,
        "PYTHONPATH": os.pathsep.join(sys.path),
        "AGENT_BOM_STATE_DIR": str(state),
        "HOME": str(state),
        **env,
    }
    log_path = tmp_path / f"{name}.log"
    process = subprocess.Popen(  # noqa: S603 - fixed argv
        [sys.executable, "-m", "agent_bom", "serve", "--host", "127.0.0.1", "--port", str(port)],
        env=full_env,
        stdout=log_path.open("wb"),
        stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if process.poll() is not None:
            log = log_path.read_text(errors="replace")
            if "address already in use" in log.lower():
                return None
            raise AssertionError(log[-4000:])
        try:
            if httpx.get(f"{base}/health", timeout=5).status_code == 200:
                return process, base, log_path
        except httpx.HTTPError:
            # Not listening yet; keep polling until the deadline.
            pass
        time.sleep(0.5)
    process.kill()
    raise AssertionError(f"{base} did not become healthy:\n{log_path.read_text(errors='replace')[-4000:]}")


def stop_server(process: subprocess.Popen[bytes]) -> None:
    process.terminate()
    try:
        process.wait(30)
    except subprocess.TimeoutExpired:
        process.kill()


def wait_until(check: Callable[[], bool], seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.5)
    return False


# Text that would mean an exception, driver detail or address reached a client.
RAW_ERROR_MARKERS = ("Traceback", "psycopg", "OperationalError", "Connection refused", "connection refused", "urlopen error", "Errno")


def raw_error_text(body: str, *extra: str) -> list[str]:
    return [marker for marker in (*RAW_ERROR_MARKERS, *extra) if marker and marker in body]
