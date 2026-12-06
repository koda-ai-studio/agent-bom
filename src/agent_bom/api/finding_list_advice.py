"""Stored AI advice joined onto a findings page after every filter and projection."""

from __future__ import annotations

from typing import Any

from fastapi import Request

from agent_bom.api.ai_assessment_read import attach_ai_assessments
from agent_bom.api.request_tenant import require_request_tenant_id


def with_ai_advice(implementation: Any, request: Request, *args: Any, **kwargs: Any) -> dict:
    """Stored advice joins the page after every filter and projection; reads never call a model."""
    return attach_ai_assessments(implementation(request, *args, **kwargs), require_request_tenant_id(request))
