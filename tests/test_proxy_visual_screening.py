"""Stdio screening must isolate failures to a single response."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from agent_bom.runtime.proxy_relay import ServerMessage, redact_visual_leaks
from agent_bom.runtime.visual_leak_detector import VisualLeakDetector


def _session(log_only=False):
    return SimpleNamespace(
        detectors=SimpleNamespace(visual=VisualLeakDetector(enabled=True)),
        options=SimpleNamespace(log_only=log_only),
        host=Mock(),
        metrics=Mock(),
        pending_tool=lambda _: "capture",
        handle_alerts=AsyncMock(),
        log_file=None,
    )


def _response(blocks):
    msg = {"jsonrpc": "2.0", "id": 7, "result": {"content": blocks}}
    return ServerMessage(msg=msg, line=json.dumps(msg).encode())


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [1, 33])
@pytest.mark.parametrize("log_only", [True, False])
async def test_unreadable_or_excess_images_alert_and_preserve_next_response(count, log_only, monkeypatch):
    session = _session(log_only)
    monkeypatch.setattr("agent_bom.runtime.visual_leak_detector._decode_image", lambda _: None)
    resp = _response([{"type": "image", "data": "invalid"}] * count)
    original = resp.line
    await redact_visual_leaks(session, resp)
    session.handle_alerts.assert_awaited_once()
    alert = session.handle_alerts.await_args.args[0][0]
    assert alert.detector == "visual_screening_failed"
    assert "invalid" not in str(alert.to_dict())
    if log_only:
        assert resp.line == original and alert.action is None
    else:
        assert alert.action == "blocked"
        assert json.loads(resp.line) == resp.msg
        assert resp.msg["id"] == 7 and "error" in resp.msg and "result" not in resp.msg
        assert b"invalid" not in resp.line
    next_response = _response([{"type": "text", "text": "ok"}])
    await redact_visual_leaks(session, next_response)
    assert next_response.msg["result"]["content"][0]["text"] == "ok"


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [TimeoutError, SyntaxError, ValueError, RuntimeError])
async def test_screening_failure_does_not_escape_or_echo_input(error):
    session = _session()
    session.detectors.visual.screen = Mock(side_effect=error("private detail"))
    resp = _response([{"type": "image", "data": "private"}])
    await redact_visual_leaks(session, resp)
    assert "error" in resp.msg and b"private" not in resp.line
    assert "private" not in str(session.handle_alerts.await_args)


@pytest.mark.asyncio
async def test_single_pass_replaces_only_screened_content():
    session = _session()
    safe = [{"type": "image", "data": "masked"}]
    session.detectors.visual.screen = Mock(return_value=([Mock()], safe))
    resp = _response([{"type": "image", "data": "original"}])
    await redact_visual_leaks(session, resp)
    session.detectors.visual.screen.assert_called_once()
    assert json.loads(resp.line)["result"]["content"] == safe
