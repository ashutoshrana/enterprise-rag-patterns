"""Haystack agent retrieval payload filter. No Haystack import."""

import json

import pytest

from enterprise_rag_patterns.integrations.haystack_agent import (
    FERPAHaystackRetrievalHook,
    filter_retrieval_payload,
)

_ALLOWED = {
    "student_id": "s",
    "institution_id": "i",
    "category": "academic_record",
    "content": "ALLOWED",
}
_CANARY = {
    "student_id": "other",
    "institution_id": "i",
    "category": "academic_record",
    "content": "SECRET_CANARY",
}
_UNTAGGED = {"content": "UNTAGGED_CANARY"}


def test_payload_filter_drops_unauthorized_documents() -> None:
    payload = json.dumps([_ALLOWED, _CANARY, _UNTAGGED])
    result = json.loads(
        filter_retrieval_payload(
            payload,
            student_id="s",
            institution_id="i",
            permitted_categories={"academic_record"},
        )
    )
    assert result == [_ALLOWED]


def test_payload_filter_leaves_non_document_json() -> None:
    payload = json.dumps({"status": "ok"})
    assert filter_retrieval_payload(payload, student_id="s", institution_id="i", permitted_categories=set()) == payload


def test_hook_serialization_round_trip() -> None:
    hook = FERPAHaystackRetrievalHook("s", "i", {"academic_record"})
    restored = FERPAHaystackRetrievalHook.from_dict(hook.to_dict())
    assert restored.permitted_categories == {"academic_record"}
    assert restored.allowed_hook_points == ("after_tool",)


def test_legacy_hook_snapshot_is_rejected() -> None:
    with pytest.raises(ValueError, match="migration"):
        FERPAHaystackRetrievalHook.from_dict({"init_parameters": {"student_id": "s", "institution_id": "i"}})
