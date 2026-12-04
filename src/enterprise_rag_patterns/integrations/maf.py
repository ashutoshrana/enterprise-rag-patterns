"""
integrations/maf.py — Microsoft Agent Framework (MAF) retrieval gate.

``FERPAAgentMiddleware.on_message`` keeps the legacy duck-typed message hook.
``as_native()`` returns Microsoft Agent Framework ``FunctionMiddleware`` that
filters retrieved documents before the tool result is returned to the model.

Install the supported extra::

    pip install 'enterprise-rag-patterns[maf]'

That extra is ``agent-framework-core>=1.26.0``. It is not part of ``[all]``.
The old ``microsoft-agent-framework`` distribution name is not used.
Qualified against agent-framework-core 1.26.0, whose ``FunctionMiddleware.process``
signature is ``(context, call_next)`` with a no-argument ``call_next``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from enterprise_rag_patterns.compliance import (
    FERPAContextPolicy,
    RecordCategory,
    StudentIdentityScope,
)

logger = logging.getLogger(__name__)


def _check_maf_available() -> None:
    """Verify the native agent_framework package is installed."""
    try:
        import agent_framework  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "agent-framework-core is required for the MAF integration. "
            "Install it with: pip install 'enterprise-rag-patterns[maf]'"
        ) from exc


class FERPAAgentMiddleware:
    """
    FERPA identity-scope filter for retrieval payloads.

    ``on_message`` preserves the duck-typed callable contract. ``as_native``
    registers Microsoft Agent Framework function middleware. The SDK import
    check runs at construction.

    Two enforcement layers per MAF message intercept:
      1. Identity pre-filter: ``student_id`` + ``institution_id`` must match scope.
      2. Category authorization: ``category`` must be in ``authorized_categories``.

    Emits a ``GovernanceAuditRecord`` per tool call (34 CFR § 99.32).

    Args:
        scope: ``StudentIdentityScope`` defining the authorized boundary.
        audit_sink: Optional callable receiving each ``AuditRecord``.
        raise_on_violation: If ``True``, raise on policy breach rather than drop.
    """

    def __init__(
        self,
        scope: StudentIdentityScope,
        audit_sink: Any | None = None,
        raise_on_violation: bool = False,
    ) -> None:
        _check_maf_available()
        self.policy = FERPAContextPolicy(scope=scope, audit_sink=audit_sink)
        self.raise_on_violation = raise_on_violation

    def as_native(self) -> Any:
        """Return SDK function middleware that filters retrieval results.

        Documents in a mapping argument named ``documents`` are filtered before
        the tool runs. After ``call_next``, a list of documents, a mapping with
        a ``documents`` list, a JSON document payload, or function-result
        content whose text is that JSON is filtered before it is returned.
        Unauthorized documents are removed. When ``raise_on_violation`` is set,
        a removal raises ``PermissionError`` and the unauthorized documents are
        not left on the context.
        """
        from agent_framework import FunctionMiddleware

        owner = self

        class NativeFERPARetrievalMiddleware(FunctionMiddleware):  # type: ignore[misc]
            async def process(self, context: Any, call_next: Any) -> None:
                arguments, removed_before, audit_before = owner._filter_arguments(context.arguments)
                context.arguments = arguments
                if removed_before and owner.raise_on_violation:
                    raise PermissionError(
                        f"FERPA: {removed_before} unauthorized document(s) blocked. audit_id={audit_before}"
                    )
                await call_next()
                filtered, removed_after, audit_after = owner._filter_tool_result(context.result)
                context.result = filtered
                if removed_after and owner.raise_on_violation:
                    raise PermissionError(
                        f"FERPA: {removed_after} unauthorized document(s) blocked. audit_id={audit_after}"
                    )

        return NativeFERPARetrievalMiddleware()

    async def on_message(self, message: Any, next_handler: Any) -> Any:
        """
        Intercept agent messages. For tool result messages containing a
        ``documents`` payload, apply FERPA filtering before passing downstream.

        Args:
            message: MAF message object (duck-typed).
            next_handler: Callable to invoke the next middleware or handler.
        """
        # Tool result messages carry retrieved documents in message.payload
        payload = getattr(message, "payload", None) or {}
        documents = payload.get("documents") if isinstance(payload, dict) else None

        if documents is not None:
            audit_id = str(uuid4())
            original_count = len(documents)
            doc_dicts = [self._to_dict(d, i) for i, d in enumerate(documents)]
            filtered_dicts = self.policy.filter_retrieved_documents(doc_dicts)
            retained_indices = {int(str(d["_idx"])) for d in filtered_dicts if "_idx" in d}
            filtered_docs = [d for i, d in enumerate(documents) if i in retained_indices]
            removed = original_count - len(filtered_docs)

            if removed > 0:
                if self.raise_on_violation:
                    raise PermissionError(f"FERPA: {removed} unauthorized document(s) blocked. audit_id={audit_id}")
                logger.warning(
                    "[FERPA_AUDIT] maf_middleware audit_id=%s removed=%d retained=%d",
                    audit_id,
                    removed,
                    len(filtered_docs),
                )

            # Mutate payload in-place
            if isinstance(payload, dict):
                payload["documents"] = filtered_docs

            # Emit 34 CFR § 99.32 audit record
            categories = self._extract_categories(filtered_docs)
            if categories:
                self.policy.record_access(
                    categories_accessed=list(categories),
                    workflow_context="maf_middleware",
                    record_id=audit_id,
                )
                logger.info(
                    "[FERPA_AUDIT] audit_id=%s total=%d removed=%d allowed=%d",
                    audit_id,
                    original_count,
                    removed,
                    len(filtered_docs),
                )

        return await next_handler(message)

    def _to_dict(self, doc: Any, index: int) -> dict[str, Any]:
        if isinstance(doc, dict):
            meta: dict[str, Any] = doc
        else:
            meta = getattr(doc, "metadata", {}) or {}
        d: dict[str, Any] = {"_idx": index}
        d.update(meta)
        d["_idx"] = index
        if "category" in meta:
            d["record_category"] = meta["category"]
        return d

    def _apply_policy(self, documents: list[Any]) -> tuple[list[Any], int, str]:
        audit_id = str(uuid4())
        original_count = len(documents)
        doc_dicts = [self._to_dict(d, i) for i, d in enumerate(documents)]
        filtered_dicts = self.policy.filter_retrieved_documents(doc_dicts)
        retained_indices = {int(str(d["_idx"])) for d in filtered_dicts if "_idx" in d}
        filtered_docs = [d for i, d in enumerate(documents) if i in retained_indices]
        removed = original_count - len(filtered_docs)
        if removed > 0 and not self.raise_on_violation:
            logger.warning(
                "[FERPA_AUDIT] maf_middleware audit_id=%s removed=%d retained=%d",
                audit_id,
                removed,
                len(filtered_docs),
            )
        categories = self._extract_categories(filtered_docs)
        if categories:
            self.policy.record_access(
                categories_accessed=list(categories),
                workflow_context="maf_middleware",
                record_id=audit_id,
            )
            logger.info(
                "[FERPA_AUDIT] audit_id=%s total=%d removed=%d allowed=%d",
                audit_id,
                original_count,
                removed,
                len(filtered_docs),
            )
        return filtered_docs, removed, audit_id

    def _filter_arguments(self, arguments: Any) -> tuple[Any, int, str]:
        if isinstance(arguments, Mapping) and isinstance(arguments.get("documents"), list):
            filtered, removed, audit_id = self._apply_policy(list(arguments["documents"]))
            updated = dict(arguments)
            updated["documents"] = filtered
            return updated, removed, audit_id
        return arguments, 0, ""

    def _filter_tool_result(self, result: Any) -> tuple[Any, int, str]:
        if isinstance(result, list) and result and all(_is_function_content(item) for item in result):
            rewritten: list[Any] = []
            removed_total = 0
            audit_id = ""
            for item in result:
                updated, removed, audit_id = self._filter_content_text(item)
                removed_total += removed
                rewritten.append(updated)
            return rewritten, removed_total, audit_id
        return self._filter_document_carrier(result)

    def _filter_content_text(self, item: Any) -> tuple[Any, int, str]:
        sources = [(attr, value) for attr in ("result", "text") if isinstance(value := getattr(item, attr, None), str)]
        for attr, current in sources:
            filtered, removed, audit_id = self._filter_document_carrier(current)
            if not removed or not isinstance(filtered, str):
                continue
            setattr(item, attr, filtered)
            for other, value in sources:
                if other != attr and value == current:
                    setattr(item, other, filtered)
            nested = getattr(item, "items", None)
            if isinstance(nested, list):
                for child in nested:
                    if getattr(child, "text", None) == current:
                        child.text = filtered
                    if getattr(child, "result", None) == current:
                        child.result = filtered
            return item, removed, audit_id
        nested = getattr(item, "items", None)
        if isinstance(nested, list):
            removed_total = 0
            audit_id = ""
            for child in nested:
                _, removed, audit_id = self._filter_content_text(child)
                removed_total += removed
            return item, removed_total, audit_id
        return item, 0, ""

    def _filter_document_carrier(self, value: Any) -> tuple[Any, int, str]:
        if isinstance(value, list):
            if _is_document_list(value):
                return self._apply_policy(value)
            return value, 0, ""
        if isinstance(value, dict) and isinstance(value.get("documents"), list):
            filtered, removed, audit_id = self._apply_policy(list(value["documents"]))
            updated = dict(value)
            updated["documents"] = filtered
            return updated, removed, audit_id
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                return value, 0, ""
            filtered, removed, audit_id = self._filter_document_carrier(parsed)
            if not removed:
                return value, 0, ""
            return json.dumps(filtered), removed, audit_id
        return value, 0, ""

    def _extract_categories(self, documents: list[Any]) -> set[RecordCategory]:
        cats: set[RecordCategory] = set()
        for doc in documents:
            if isinstance(doc, dict):
                meta: dict[str, Any] = doc
            else:
                meta = getattr(doc, "metadata", {}) or {}
            raw = meta.get("category") or meta.get("record_category")
            if raw is not None:
                try:
                    cats.add(RecordCategory(raw))
                except ValueError:
                    pass
        return cats


def _is_function_content(item: Any) -> bool:
    return not isinstance(item, dict) and hasattr(item, "text") and hasattr(item, "type")


def _looks_like_document(item: Any) -> bool:
    if isinstance(item, dict):
        keys = set(item)
    else:
        meta = getattr(item, "metadata", None)
        if not isinstance(meta, dict):
            return False
        keys = set(meta)
    return bool(keys & {"student_id", "institution_id", "category", "record_category", "classification"})


def _is_document_list(value: list[Any]) -> bool:
    return any(_looks_like_document(item) for item in value)
