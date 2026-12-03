"""
Haystack 3 Agent hook for identity-scoped retrieval results.

Haystack 3.5.0 runs ``before_tool`` before any tool executes, so that point
does not yet have retrieved documents. ``after_tool`` runs once tool-result
messages are in ``state.data["messages"]`` and before the next model call.
This hook belongs on ``after_tool``.

The hook is a Haystack ``Hook``: ``run(state)``, ``to_dict``, and
``from_dict``. Haystack 2.20 has no Agent hook protocol. Importing this
module does not import Haystack.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from .haystack import FERPAHaystackFilter

logger = logging.getLogger(__name__)

_DOCUMENT_KEYS = {"student_id", "institution_id", "category", "record_category", "classification"}


class _PayloadDocument:
    def __init__(self, meta: dict[str, Any], content: str) -> None:
        self.meta = meta
        self.content = content


def filter_retrieval_payload(
    payload: str,
    *,
    student_id: str,
    institution_id: str,
    permitted_categories: set[str] | None = None,
    unrestricted_categories: bool = False,
) -> str:
    """Filter a tool-result string when it is a JSON document list.

    Other strings are returned unchanged. The returned JSON keeps the original
    document dictionaries that the policy allowed.
    """
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return payload
    documents = _document_entries(parsed)
    if documents is None:
        return payload
    carriers = [_PayloadDocument(meta=dict(item), content=str(item.get("content", ""))) for item in documents]
    filtered = FERPAHaystackFilter().run(
        carriers,
        student_id,
        institution_id,
        permitted_categories,
        unrestricted_categories,
    )["filtered_documents"]
    allowed = [item.meta for item in filtered]
    removed = len(documents) - len(allowed)
    if removed:
        logger.info(
            "[FERPA_AUDIT] event=haystack_agent_hook total=%d removed=%d allowed=%d",
            len(documents),
            removed,
            len(allowed),
        )
    if isinstance(parsed, dict):
        rewritten = dict(parsed)
        rewritten["documents"] = allowed
        return json.dumps(rewritten)
    return json.dumps(allowed)


def _document_entries(parsed: Any) -> list[dict[str, Any]] | None:
    if isinstance(parsed, dict) and isinstance(parsed.get("documents"), list):
        entries = parsed["documents"]
    elif isinstance(parsed, list):
        entries = parsed
    else:
        return None
    if not entries or not all(isinstance(item, dict) for item in entries):
        return None
    if not any(_DOCUMENT_KEYS & set(item) for item in entries):
        return None
    typed: list[dict[str, Any]] = list(entries)
    return typed


class FERPAHaystackRetrievalHook:
    """Filter retrieval JSON in Haystack 3 ``after_tool`` results.

    Register it only on ``after_tool``. ``allowed_hook_points`` tells the
    Agent to reject any other point.

    Args:
        student_id: Authorised student identifier.
        institution_id: Authorised institution identifier.
        permitted_categories: Private categories this call may return.
            Omitted, ``None`` and empty grants deny private categories.
        unrestricted_categories: Explicit boolean wildcard. Identity checks
            still apply.
        category_contract_version: Must be ``2``.
    """

    allowed_hook_points = ("after_tool",)

    def __init__(
        self,
        student_id: str,
        institution_id: str,
        permitted_categories: set[str] | None = None,
        unrestricted_categories: bool = False,
        category_contract_version: int = 2,
    ) -> None:
        if type(category_contract_version) is not int or category_contract_version != 2:
            raise ValueError("Review category grants and explicitly migrate category_contract_version to 2")
        for name, value in (("student_id", student_id), ("institution_id", institution_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if permitted_categories is not None and not isinstance(permitted_categories, set):
            raise ValueError("permitted_categories must be a set or None")
        if not isinstance(unrestricted_categories, bool):
            raise ValueError("unrestricted_categories must be a bool")
        self.student_id = student_id
        self.institution_id = institution_id
        self.permitted_categories = permitted_categories
        self.unrestricted_categories = unrestricted_categories

    def run(self, state: Any) -> None:
        """Replace tool-result JSON with the authorised document subset."""
        from haystack.components.agents.state.state_utils import replace_values
        from haystack.dataclasses import ChatMessage

        messages = list(state.data.get("messages") or [])
        rewritten: list[Any] = []
        changed = False
        for message in messages:
            results = getattr(message, "tool_call_results", None) or []
            if len(results) != 1 or not isinstance(results[0].result, str):
                rewritten.append(message)
                continue
            current = results[0].result
            updated = filter_retrieval_payload(
                current,
                student_id=self.student_id,
                institution_id=self.institution_id,
                permitted_categories=self.permitted_categories,
                unrestricted_categories=self.unrestricted_categories,
            )
            if updated == current:
                rewritten.append(message)
                continue
            rewritten.append(
                ChatMessage.from_tool(
                    updated,
                    origin=results[0].origin,
                    error=results[0].error,
                    meta=dict(message.meta),
                )
            )
            changed = True
        if changed:
            state.set("messages", rewritten, handler_override=replace_values)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the grant. Categories are stored as a sorted list."""
        categories = None if self.permitted_categories is None else sorted(self.permitted_categories)
        return {
            "type": f"{type(self).__module__}.{type(self).__name__}",
            "init_parameters": {
                "student_id": self.student_id,
                "institution_id": self.institution_id,
                "permitted_categories": categories,
                "unrestricted_categories": self.unrestricted_categories,
                "category_contract_version": 2,
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FERPAHaystackRetrievalHook:
        """Rebuild a hook. A missing contract version is rejected."""
        params = dict(data.get("init_parameters") or {})
        contract_version = params.get("category_contract_version")
        if type(contract_version) is not int or contract_version != 2:
            raise ValueError("Legacy category wildcard semantics require explicit migration to contract 2")
        categories = params.get("permitted_categories")
        if categories is not None:
            params["permitted_categories"] = set(categories)
        return cls(**params)
