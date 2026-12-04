"""
integrations/llama_index_workflow.py — LlamaIndex Workflow integration.

Provides ``FERPAWorkflowStep``, a callable step that enforces FERPA
identity-scope filtering inside a LlamaIndex ``Workflow``.

Qualified against llama-index-core 0.13.0 and 0.14.26. On 0.14.26,
``Workflow`` no longer exposes ``send_event``, ``stream_events``,
``add_workflows``, ``is_done``, or ``run_from``. ``Context.send_event`` and
``Context.store`` remain. This module does not call the removed methods.
A literal ``stepwise`` method was not present on ``Workflow`` in 0.13.0, so
that part of the 0.14 migration note was not confirmed as an attribute name.

Installation::

    pip install 'enterprise-rag-patterns[llama-index]'

Usage::

    from llama_index.core.workflow import StartEvent, StopEvent, Workflow, step
    from enterprise_rag_patterns.integrations.llama_index_workflow import (
        FERPAWorkflowStep,
        FERPAFilterEvent,
    )
    from enterprise_rag_patterns.compliance import StudentIdentityScope, RecordCategory

    scope = StudentIdentityScope(
        student_id="stu_001",
        institution_id="inst_abc",
        authorized_categories={RecordCategory.ACADEMIC_RECORD},
    )

    class Retrieved(StartEvent):
        nodes: list

    class EnrollmentWorkflow(Workflow):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.ferpa_step = FERPAWorkflowStep(scope=scope)

        @step
        async def authorize(self, event: Retrieved) -> StopEvent:
            filtered = await self.ferpa_step(FERPAFilterEvent(nodes=event.nodes))
            return StopEvent(result=filtered.nodes)
"""

from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from enterprise_rag_patterns.compliance import (
    FERPAContextPolicy,
    RecordCategory,
    StudentIdentityScope,
)

logger = logging.getLogger(__name__)


def _check_llama_index_available() -> None:
    """Verify llama-index-core is installed."""
    try:
        import llama_index.core.workflow  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "llama-index-core>=0.13.0 is required for FERPAWorkflowStep. "
            "Install it with: pip install 'enterprise-rag-patterns[llama-index]'"
        ) from exc


class FERPAFilterEvent:
    """
    LlamaIndex Workflow event carrying a list of nodes and an optional scope.

    Passed between the retrieval step and the synthesis step; allows the
    ``FERPAWorkflowStep`` to intercept and filter in-workflow.

    Args:
        nodes: List of ``NodeWithScore`` objects from the retriever.
        query: The original query string (passed through to synthesis).
        scope_override: Optional scope override; uses the step's scope if None.
    """

    def __init__(
        self,
        nodes: list[Any],
        query: str = "",
        scope_override: StudentIdentityScope | None = None,
    ) -> None:
        self.nodes = nodes
        self.query = query
        self.scope_override = scope_override


class FERPAWorkflowStep:
    """
    LlamaIndex Workflow step that enforces FERPA identity-scope filtering
    on a list of ``NodeWithScore`` objects emitted by the retrieval step.

    Implements the ``@step`` contract via duck typing; the class is usable
    as a workflow step by returning the filtered ``FERPAFilterEvent``.

    Args:
        scope: Default ``StudentIdentityScope`` for this step.
        audit_sink: Optional callable receiving ``AuditRecord`` per call.
        raise_on_violation: If ``True``, raise on any FERPA violation.
    """

    def __init__(
        self,
        scope: StudentIdentityScope,
        audit_sink: Any | None = None,
        raise_on_violation: bool = False,
    ) -> None:
        _check_llama_index_available()
        self._default_scope = scope
        self._audit_sink = audit_sink
        self._raise_on_violation = raise_on_violation

    async def __call__(self, event: FERPAFilterEvent) -> FERPAFilterEvent:
        """
        Filter nodes in the event, enforcing the FERPA identity scope.

        Returns the same ``FERPAFilterEvent`` with ``nodes`` replaced by
        the authorized subset.
        """
        scope = event.scope_override or self._default_scope
        policy = FERPAContextPolicy(scope=scope, audit_sink=self._audit_sink)

        nodes = event.nodes or []
        audit_id = str(uuid4())
        original_count = len(nodes)

        doc_dicts = [self._node_to_dict(n, i) for i, n in enumerate(nodes)]
        filtered_dicts = policy.filter_retrieved_documents(doc_dicts)
        retained_indices = {int(str(d["_idx"])) for d in filtered_dicts if "_idx" in d}
        filtered_nodes = [n for i, n in enumerate(nodes) if i in retained_indices]
        removed = original_count - len(filtered_nodes)

        if removed > 0:
            if self._raise_on_violation:
                raise PermissionError(f"FERPA: {removed} unauthorized node(s) blocked. audit_id={audit_id}")
            logger.warning(
                "[FERPA_AUDIT] llama_index_workflow audit_id=%s removed=%d retained=%d",
                audit_id,
                removed,
                len(filtered_nodes),
            )

        categories = self._extract_categories(filtered_nodes)
        if categories:
            policy.record_access(
                categories_accessed=list(categories),
                workflow_context="llama_index_workflow",
                record_id=audit_id,
            )
            logger.info(
                "[FERPA_AUDIT] audit_id=%s total=%d removed=%d allowed=%d",
                audit_id,
                original_count,
                removed,
                len(filtered_nodes),
            )

        event.nodes = filtered_nodes
        return event

    def _node_to_dict(self, node: Any, index: int) -> dict[str, Any]:
        """Extract metadata from a NodeWithScore into a dict for FERPAContextPolicy."""
        node_obj = getattr(node, "node", node)
        meta: dict[str, Any] = getattr(node_obj, "metadata", {}) or {}
        d: dict[str, Any] = {"_idx": index}
        d.update(meta)
        d["_idx"] = index
        if "category" in meta:
            d["record_category"] = meta["category"]
        return d

    def _extract_categories(self, nodes: list[Any]) -> set[RecordCategory]:
        cats: set[RecordCategory] = set()
        for node in nodes:
            node_obj = getattr(node, "node", node)
            meta: dict[str, Any] = getattr(node_obj, "metadata", {}) or {}
            raw = meta.get("category") or meta.get("record_category")
            if raw is not None:
                try:
                    cats.add(RecordCategory(raw))
                except ValueError:
                    pass
        return cats
