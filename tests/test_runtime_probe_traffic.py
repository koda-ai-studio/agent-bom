"""Check that acceptance traffic stays bounded and every response is checked."""

import threading

import httpx
import pytest

from scripts.demo import runtime_acceptance_probe as probe


@pytest.mark.parametrize("denied", [False, True])
def test_gateway_burst_is_bounded_and_checks_every_call(monkeypatch, denied: bool) -> None:
    barrier = threading.Barrier(4, timeout=3)
    workers: set[int] = set()
    received: list[int] = []
    lock = threading.Lock()

    def post(self, url, *, headers, json):
        index = json["id"]
        with lock:
            workers.add(threading.get_ident())
            received.append(index)
        if index < 4:
            barrier.wait()
        return httpx.Response(403 if denied and index == 1 else 200, json={"result": {}})

    monkeypatch.setattr(httpx.Client, "post", post)
    config = dict(mode="call", count=205, identity_token="identity", transport_token="transport")
    if denied:
        with pytest.raises(AssertionError, match="Gateway scoped allow failed"):
            probe.run(config)
    else:
        assert probe.run(config) == {"calls": 205}
    assert sorted(received) == list(range(205))
    assert len(workers) == 4


def test_post_restart_traffic_remains_sequential(monkeypatch) -> None:
    received = []

    def post(self, url, *, headers, json):
        received.append(json["id"])
        return httpx.Response(200, json={"result": {}})

    monkeypatch.setattr(httpx.Client, "post", post)
    assert probe.run(dict(mode="call", count=7, identity_token="identity", transport_token="transport")) == {"calls": 7}
    assert received == list(range(7))
