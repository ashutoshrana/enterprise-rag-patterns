"""
integrations/haystack.py — Haystack component for FERPA-compliant document filtering.

Provides ``FERPAHaystackFilter``, a Haystack ``@component`` that filters a list
of ``Document`` objects to only those matching the authorised student identity
scope. The tested floor is Haystack 2.20.0. Haystack 3.x is the primary
qualified line (haystack-ai 3.5.0). This component does not open clients or
other external resources, so it has no ``warm_up`` step.

The ``haystack`` package is imported lazily so this module can be imported
without ``haystack-ai`` installed.  The ``@component`` decorator is applied
at class instantiation time (lazy-registration pattern) rather than at module
import time, keeping the lazy-import guarantee intact.

Regulatory context:
  FERPA 34 CFR § 99.3 — education records may only be retrieved for the
  student with legitimate educational interest in the requesting context.
  Pre-filtering at the pipeline component layer ensures records are scoped
  before reaching the LLM prompt assembly step.
"""

from __future__ import annotations

import logging
from importlib.util import find_spec
from typing import Any

logger = logging.getLogger(__name__)


class FERPAHaystackFilter:
    """
    Haystack pipeline component that enforces FERPA document-level scoping.

    Filters ``Document`` objects on ``document.meta["student_id"]`` and
    ``document.meta["institution_id"]``.  Optionally further restricts to
    documents whose ``document.meta["category"]`` is in *permitted_categories*.

    Missing identity/category metadata is denied. Public documents require
    classification="public" and neither identity key.

    Registration: Because ``@component`` must be applied to a class that Haystack
    discovers at pipeline-serialization time, the decorator is applied lazily
    at construction when Haystack is installed. This keeps
    the module importable without ``haystack-ai`` installed.

    Haystack 3 deserializes pipelines only from an allowlist
    (``haystack``, ``haystack_integrations``, ``haystack_experimental``,
    ``builtins``, ``typing``, and ``collections`` by default). Loading a saved
    pipeline that contains this component requires the component module, for
    example ``allowed_modules=["enterprise_rag_patterns.integrations._haystack_component"]``
    on ``Pipeline.load`` / ``loads`` / ``from_dict``,
    ``haystack.core.serialization.allow_deserialization_module(...)``, or
    ``HAYSTACK_DESERIALIZATION_ALLOWLIST``. Allow every other custom component
    in the same file. ``unsafe=True`` bypasses the check and is not the
    supported setting.

    Usage (Haystack pipeline)::

        from haystack import Pipeline
        from enterprise_rag_patterns.integrations.haystack import FERPAHaystackFilter

        pipe = Pipeline()
        pipe.add_component("ferpa_filter", FERPAHaystackFilter())
        pipe.connect("retriever.documents", "ferpa_filter.documents")
        result = pipe.run({
            "ferpa_filter": {
                "student_id": "S-001",
                "institution_id": "acme-univ",
                "permitted_categories": {"academic_record"},
            }
        })
        filtered_docs = result["ferpa_filter"]["filtered_documents"]
    """

    def __new__(cls, category_contract_version: int = 2) -> FERPAHaystackFilter:
        if cls is FERPAHaystackFilter and find_spec("haystack") is not None:
            return _make_haystack_component()(category_contract_version=category_contract_version)
        return super().__new__(cls)

    def __init__(self, category_contract_version: int = 2) -> None:
        if type(category_contract_version) is not int or category_contract_version != 2:
            raise ValueError("Review category grants and explicitly migrate category_contract_version to 2")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FERPAHaystackFilter:
        contract_version = data.get("init_parameters", {}).get("category_contract_version")
        if type(contract_version) is not int or contract_version != 2:
            raise ValueError("Legacy category wildcard semantics require explicit migration to contract 2")
        return cls(**data["init_parameters"])

    def to_dict(self) -> dict[str, Any]:
        """Serialize through the public constructor, preserving lazy registration."""
        return {
            "type": f"{type(self).__module__}.{type(self).__name__}",
            "init_parameters": {"category_contract_version": 2},
        }

    def run(
        self,
        documents: list[Any],
        student_id: str,
        institution_id: str,
        permitted_categories: set[str] | None = None,
        unrestricted_categories: bool = False,
    ) -> dict[str, list[Any]]:
        """
        Filter *documents* to those matching the authorised FERPA scope.

        This method conforms to the Haystack component ``run`` protocol:
        it accepts typed inputs and returns a dict of named outputs.

        Args:
            documents: List of Haystack ``Document`` objects (or duck-typed
                objects with a ``.meta`` dict attribute).
            student_id: Authorised student identifier; documents tagged with a
                different ``student_id`` are excluded.
            institution_id: Authorised institution identifier; documents tagged
                with a different ``institution_id`` are excluded.
            permitted_categories: Optional whitelist of category strings.  When
                provided, documents whose ``meta["category"]`` is not in the set
                are excluded. Omitted, None and empty grants deny private categories.
            unrestricted_categories: Explicit trusted wildcard; identity checks still apply.

        Returns:
            ``{"filtered_documents": [...]}`` — dict keyed by Haystack output name.
        """
        for name, value in (("student_id", student_id), ("institution_id", institution_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if not isinstance(unrestricted_categories, bool):
            raise ValueError("unrestricted_categories must be a bool")

        filtered: list[Any] = []
        removed = 0

        for doc in documents:
            meta: dict[str, Any] = getattr(doc, "meta", {}) or {}

            if meta.get("classification") == "public" and "student_id" not in meta and "institution_id" not in meta:
                filtered.append(doc)
                continue
            if not all(
                isinstance(meta.get(key), str) and meta[key].strip()
                for key in ("student_id", "institution_id", "category")
            ):
                removed += 1
                continue
            doc_student = meta.get("student_id")
            if doc_student is not None and doc_student != student_id:
                removed += 1
                continue

            doc_institution = meta.get("institution_id")
            if doc_institution is not None and doc_institution != institution_id:
                removed += 1
                continue

            if not unrestricted_categories:
                doc_category = meta.get("category")
                if doc_category is not None and doc_category not in (permitted_categories or set()):
                    removed += 1
                    continue

            filtered.append(doc)

        logger.info(
            "[FERPA_AUDIT] event=haystack_filter total=%d removed=%d allowed=%d",
            len(documents),
            removed,
            len(filtered),
        )

        return {"filtered_documents": filtered}


def _make_haystack_component() -> type[FERPAHaystackFilter]:
    """Import the registered component only when Haystack is requested."""
    from ._haystack_component import RegisteredFERPAHaystackFilter

    return RegisteredFERPAHaystackFilter
