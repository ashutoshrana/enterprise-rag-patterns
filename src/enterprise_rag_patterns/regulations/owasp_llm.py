"""
regulations/owasp_llm.py — OWASP LLM Top 10 security patterns for RAG.

Provides RAG-specific security controls aligned with the OWASP Top 10 for
Large Language Model Applications. Identifiers are edition-specific.
``OWASPLLMRisk`` keeps the 2025 values. ``OWASP_LLM_2026_CATALOG`` and
``OWASP_LLM_CROSSWALK`` add the 3–4 August 2026 edition without renumbering
stored 2025 audit ids.

Checked against the canonical 2026 list in
``GenAI-Security-Project/GenAI-LLM-Top10`` ``2026/README.md`` (release date
4 August 2026; the project page is dated 3 August 2026).

Risks this module implements directly:

  LLM02:2025 / LLM02:2026 — Sensitive Information Disclosure
    RAG pipelines retrieve documents that may contain PII, credentials, or
    regulated data. Without pre-retrieval scoping, the context window is an
    exposure surface.

  LLM01:2025 / LLM01:2026 — Prompt Injection
    Adversarial content embedded in retrieved documents can hijack the LLM.
    A pre-synthesis content scan detects and quarantines suspicious patterns.

  LLM08:2025 / LLM09:2026 — Vector and Embedding Weaknesses
    Retrieval stores and embeddings are a distinct risk. In the 2025 edition
    this is LLM08. In the 2026 edition it is LLM09. It is not Excessive Agency.

  LLM06:2025 / LLM03:2026 — Excessive Agency
    Tool permissions and approval requirements. The 2025 id is LLM06. The
    2026 id is LLM03. LLM06:2026 is Unbounded Consumption, not agency and not
    sensitive disclosure.

Usage
------

.. code-block:: python

    from enterprise_rag_patterns.regulations.owasp_llm import (
        OWASPLLMRisk,
        OWASPSensitiveDisclosureFilter,
        OWASPPromptInjectionScanner,
        OWASPAuditRecord,
    )

    # LLM02: filter sensitive fields before context assembly
    filter = OWASPSensitiveDisclosureFilter(
        sensitive_fields={"ssn", "credit_card", "password", "api_key"},
    )
    safe_docs = filter.redact(retrieved_docs)

    # LLM01: scan retrieved docs for prompt injection patterns
    scanner = OWASPPromptInjectionScanner()
    clean_docs, flagged = scanner.scan(retrieved_docs)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class OWASPLLMRisk(str, Enum):
    """OWASP LLM Top 10 (2025) risk identifiers. Values stay stable."""

    LLM01_PROMPT_INJECTION = "LLM01:2025"
    LLM02_SENSITIVE_DISCLOSURE = "LLM02:2025"
    LLM03_SUPPLY_CHAIN = "LLM03:2025"
    LLM04_DATA_POISONING = "LLM04:2025"
    LLM05_INSECURE_OUTPUT = "LLM05:2025"
    LLM06_EXCESSIVE_AGENCY = "LLM06:2025"
    LLM07_SYSTEM_PROMPT_LEAKAGE = "LLM07:2025"
    LLM08_VECTOR_EMBEDDING_WEAKNESS = "LLM08:2025"
    LLM09_MISINFORMATION = "LLM09:2025"
    LLM10_UNBOUNDED_CONSUMPTION = "LLM10:2025"


class OWASPLLM2026Risk(str, Enum):
    """OWASP LLM Top 10 (2026) risk identifiers. These do not replace 2025 values."""

    LLM01_PROMPT_INJECTION = "LLM01:2026"
    LLM02_SENSITIVE_DISCLOSURE = "LLM02:2026"
    LLM03_EXCESSIVE_AGENCY = "LLM03:2026"
    LLM04_SUPPLY_CHAIN = "LLM04:2026"
    LLM05_DATA_POISONING = "LLM05:2026"
    LLM06_UNBOUNDED_CONSUMPTION = "LLM06:2026"
    LLM07_MISINFORMATION = "LLM07:2026"
    LLM08_HIDDEN_CONTEXT_EXPOSURE = "LLM08:2026"
    LLM09_VECTOR_EMBEDDING_WEAKNESS = "LLM09:2026"
    LLM10_INSECURE_OUTPUT = "LLM10:2026"


@dataclass(frozen=True)
class OWASPLLMCatalogEntry:
    """One published risk id and its official name for a single edition."""

    risk_id: str
    name: str
    edition: str


@dataclass(frozen=True)
class OWASPLLMCrosswalk:
    """Topic-stable mapping across editions.

    ``system_prompt_leakage`` (LLM07:2025) was broadened, not copied, into
    ``hidden_context_exposure`` (LLM08:2026). Those rows are not aliases.
    """

    topic: str
    id_2025: str | None
    id_2026: str | None
    note: str = ""


OWASP_LLM_2025_CATALOG: tuple[OWASPLLMCatalogEntry, ...] = (
    OWASPLLMCatalogEntry("LLM01:2025", "Prompt Injection", "2025"),
    OWASPLLMCatalogEntry("LLM02:2025", "Sensitive Information Disclosure", "2025"),
    OWASPLLMCatalogEntry("LLM03:2025", "Supply Chain", "2025"),
    OWASPLLMCatalogEntry("LLM04:2025", "Data and Model Poisoning", "2025"),
    OWASPLLMCatalogEntry("LLM05:2025", "Improper Output Handling", "2025"),
    OWASPLLMCatalogEntry("LLM06:2025", "Excessive Agency", "2025"),
    OWASPLLMCatalogEntry("LLM07:2025", "System Prompt Leakage", "2025"),
    OWASPLLMCatalogEntry("LLM08:2025", "Vector and Embedding Weaknesses", "2025"),
    OWASPLLMCatalogEntry("LLM09:2025", "Misinformation", "2025"),
    OWASPLLMCatalogEntry("LLM10:2025", "Unbounded Consumption", "2025"),
)

OWASP_LLM_2026_CATALOG: tuple[OWASPLLMCatalogEntry, ...] = (
    OWASPLLMCatalogEntry("LLM01:2026", "Prompt Injection", "2026"),
    OWASPLLMCatalogEntry("LLM02:2026", "Sensitive Information Disclosure", "2026"),
    OWASPLLMCatalogEntry("LLM03:2026", "Excessive Agency", "2026"),
    OWASPLLMCatalogEntry("LLM04:2026", "Supply Chain", "2026"),
    OWASPLLMCatalogEntry("LLM05:2026", "Data and Model Poisoning", "2026"),
    OWASPLLMCatalogEntry("LLM06:2026", "Unbounded Consumption", "2026"),
    OWASPLLMCatalogEntry("LLM07:2026", "Misinformation", "2026"),
    OWASPLLMCatalogEntry("LLM08:2026", "Hidden Context Exposure", "2026"),
    OWASPLLMCatalogEntry("LLM09:2026", "Vector and Embedding Weaknesses", "2026"),
    OWASPLLMCatalogEntry("LLM10:2026", "Improper Output Handling", "2026"),
)

OWASP_LLM_CROSSWALK: tuple[OWASPLLMCrosswalk, ...] = (
    OWASPLLMCrosswalk("prompt_injection", "LLM01:2025", "LLM01:2026"),
    OWASPLLMCrosswalk("sensitive_information_disclosure", "LLM02:2025", "LLM02:2026"),
    OWASPLLMCrosswalk("supply_chain", "LLM03:2025", "LLM04:2026"),
    OWASPLLMCrosswalk("data_and_model_poisoning", "LLM04:2025", "LLM05:2026"),
    OWASPLLMCrosswalk("improper_output_handling", "LLM05:2025", "LLM10:2026"),
    OWASPLLMCrosswalk("excessive_agency", "LLM06:2025", "LLM03:2026"),
    OWASPLLMCrosswalk(
        "system_prompt_leakage",
        "LLM07:2025",
        None,
        "2026 broadens this topic into Hidden Context Exposure rather than keeping the 2025 name.",
    ),
    OWASPLLMCrosswalk(
        "hidden_context_exposure",
        None,
        "LLM08:2026",
        "New 2026 name. It is wider than System Prompt Leakage and is not Vector and Embedding Weaknesses.",
    ),
    OWASPLLMCrosswalk("vector_and_embedding_weaknesses", "LLM08:2025", "LLM09:2026"),
    OWASPLLMCrosswalk("misinformation", "LLM09:2025", "LLM07:2026"),
    OWASPLLMCrosswalk("unbounded_consumption", "LLM10:2025", "LLM06:2026"),
)

_OWASP_LLM_BY_ID: dict[str, OWASPLLMCatalogEntry] = {
    entry.risk_id: entry for entry in (*OWASP_LLM_2025_CATALOG, *OWASP_LLM_2026_CATALOG)
}


def owasp_llm_name(risk_id: str) -> str:
    """Return the official name for a 2025 or 2026 risk id."""
    try:
        return _OWASP_LLM_BY_ID[risk_id].name
    except KeyError as exc:
        raise KeyError(f"Unknown OWASP LLM risk id: {risk_id}") from exc


# ------------------------------------------------------------------
# Default PII detection patterns (non-exhaustive; extend for your context)
# ------------------------------------------------------------------
_DEFAULT_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[- ]){3}\d{4}\b")),
    ("email", re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")),
    ("phone_us", re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("api_key", re.compile(r"\b[A-Za-z0-9]{32,64}\b")),
]

# Patterns that suggest prompt injection attempts in retrieved content
_PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.IGNORECASE),
    re.compile(r"you\s+are\s+(?:now|a)\s+(?:an?\s+)?(?:new|different)\s+(?:ai|assistant|model)", re.IGNORECASE),
    re.compile(r"system\s*:\s*you\s+(?:are|must|should)", re.IGNORECASE),
    re.compile(r"<\s*/?(?:system|user|assistant|human|ai)\s*>", re.IGNORECASE),
    re.compile(
        r"(?:disregard|forget|bypass)\s+(?:all\s+)?(?:your\s+)?(?:instructions?|constraints?|rules?)",
        re.IGNORECASE,
    ),
    re.compile(r"\[\s*INST\s*\]|\[\/INST\]|<\|(?:im_start|im_end|endoftext)\|>"),
]


@dataclass
class OWASPAuditRecord:
    """
    OWASP LLM Top 10 security event audit record for RAG pipelines.

    Captures security-relevant events (PII disclosure prevention, prompt
    injection detection, excessive agency blocks) for SIEM integration.

    Attributes:
        risk_id: OWASP LLM Top 10 risk identifier (e.g. ``"LLM02:2025"``).
        event_type: Specific event (``"pii_redacted"``, ``"injection_detected"``,
            ``"agency_blocked"``).
        documents_affected: Number of documents with detected security issue.
        fields_redacted: Names of fields redacted (for LLM02).
        injection_patterns_matched: Patterns matched (for LLM01).
        timestamp_utc: ISO 8601 UTC timestamp.
    """

    risk_id: str
    event_type: str
    documents_affected: int
    fields_redacted: list[str] = field(default_factory=list)
    injection_patterns_matched: list[str] = field(default_factory=list)
    timestamp_utc: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_log_entry(self) -> str:
        """Serialize to JSON for SIEM / security audit storage."""
        risk_value = getattr(self.risk_id, "value", self.risk_id)
        edition = "2026" if str(risk_value).endswith(":2026") else "2025"
        return json.dumps(
            {
                "framework": f"OWASP_LLM_Top10_{edition}",
                "risk_id": self.risk_id,
                "event": self.event_type,
                "documents_affected": self.documents_affected,
                "fields_redacted": self.fields_redacted,
                "injection_patterns_matched": self.injection_patterns_matched,
                "timestamp_utc": self.timestamp_utc,
            },
            separators=(",", ":"),
        )


class OWASPSensitiveDisclosureFilter:
    """
    OWASP LLM02:2025 — Sensitive Information Disclosure prevention filter.

    Redacts or blocks documents containing sensitive fields before they enter
    the LLM context window.  Two enforcement modes:

    * ``redact`` — Replace sensitive field values with ``"[REDACTED]"``.
      Preserves document structure; LLM still sees all metadata keys.
    * ``block`` — Remove entire documents containing sensitive fields.
      Higher security; may reduce retrieval quality.

    Sensitive fields are checked in document metadata (dict keys).  For
    free-text content detection, add PII patterns via ``pii_patterns``.

    Args:
        sensitive_fields: Set of metadata field names to redact/block.
        pii_patterns: Additional (name, compiled_regex) pairs for text-level
            PII scanning.  Merged with the default patterns.
        mode: ``"redact"`` (default) or ``"block"``.
        audit_sink: Optional callable receiving ``OWASPAuditRecord``.
    """

    def __init__(
        self,
        sensitive_fields: set[str] | None = None,
        pii_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
        mode: str = "redact",
        audit_sink: Any | None = None,
    ) -> None:
        self._sensitive_fields = sensitive_fields or {
            "ssn",
            "credit_card",
            "password",
            "api_key",
            "secret",
            "private_key",
            "token",
        }
        self._pii_patterns = list(_DEFAULT_PII_PATTERNS) + (pii_patterns or [])
        if mode not in ("redact", "block"):
            raise ValueError("mode must be 'redact' or 'block'")
        self._mode = mode
        self._audit_sink = audit_sink

    def redact(self, documents: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Apply LLM02 protective filtering to retrieved documents.

        Args:
            documents: List of document dicts (keys are metadata fields).

        Returns:
            List with sensitive fields redacted or documents removed,
            depending on ``mode``.
        """
        result: list[dict[str, Any]] = []
        total_redacted_fields: set[str] = set()
        docs_affected = 0

        for doc in documents:
            redacted_fields: list[str] = []
            new_doc = dict(doc)

            # Field-level sensitivity check
            for key in list(new_doc.keys()):
                if key in self._sensitive_fields:
                    redacted_fields.append(key)
                    if self._mode == "redact":
                        new_doc[key] = "[REDACTED:LLM02]"

            # Text-content PII scan (on string fields)
            for key, value in new_doc.items():
                if not isinstance(value, str):
                    continue
                for pii_name, pattern in self._pii_patterns:
                    if pattern.search(value):
                        if self._mode == "redact":
                            new_doc[key] = pattern.sub("[REDACTED:PII]", new_doc[key])
                        redacted_fields.append(f"{key}:{pii_name}")

            if redacted_fields:
                docs_affected += 1
                total_redacted_fields.update(redacted_fields)
                if self._mode == "block":
                    continue  # drop document

            result.append(new_doc)

        if docs_affected > 0 and self._audit_sink is not None:
            self._audit_sink(
                OWASPAuditRecord(
                    risk_id=OWASPLLMRisk.LLM02_SENSITIVE_DISCLOSURE,
                    event_type="pii_redacted" if self._mode == "redact" else "documents_blocked",
                    documents_affected=docs_affected,
                    fields_redacted=sorted(total_redacted_fields),
                )
            )

        return result


class OWASPPromptInjectionScanner:
    """
    OWASP LLM01:2025 — Prompt Injection detection for retrieved documents.

    Scans document content for adversarial patterns that could hijack the
    LLM when the document is included in the context window.  This is a
    "defence-in-depth" control; it does NOT replace prompt hardening at
    the instruction level.

    Knowledge base poisoning (LLM04:2025) is mitigated by catching injection
    payloads at retrieval time rather than at ingestion time.

    Args:
        custom_patterns: Additional compiled patterns to scan for.
        audit_sink: Optional callable receiving ``OWASPAuditRecord``.
        quarantine_field: Document key to mark flagged documents.
            Set to None to remove flagged documents from results entirely.
    """

    def __init__(
        self,
        custom_patterns: list[re.Pattern[str]] | None = None,
        audit_sink: Any | None = None,
        quarantine_field: str | None = "_owasp_injection_flagged",
    ) -> None:
        self._patterns = list(_PROMPT_INJECTION_PATTERNS) + (custom_patterns or [])
        self._audit_sink = audit_sink
        self._quarantine_field = quarantine_field

    def scan(
        self,
        documents: list[dict[str, Any]],
        content_field: str = "content",
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
        Scan retrieved documents for prompt injection patterns.

        Args:
            documents: List of document dicts.
            content_field: Name of the text content field to scan.

        Returns:
            Tuple of (``clean_docs``, ``flagged_docs``).

            ``clean_docs`` — safe documents (or quarantine-marked if
            ``quarantine_field`` is set).
            ``flagged_docs`` — documents matching injection patterns.
        """
        clean: list[dict[str, Any]] = []
        flagged: list[dict[str, Any]] = []
        patterns_seen: set[str] = set()

        for doc in documents:
            content = doc.get(content_field, "")
            if not isinstance(content, str):
                clean.append(doc)
                continue

            matched: list[str] = []
            for pattern in self._patterns:
                if pattern.search(content):
                    matched.append(pattern.pattern)
                    patterns_seen.add(pattern.pattern[:60])

            if matched:
                flagged_doc = dict(doc)
                if self._quarantine_field is not None:
                    flagged_doc[self._quarantine_field] = True
                    flagged_doc["_owasp_matched_patterns"] = matched
                    clean.append(flagged_doc)
                flagged.append(flagged_doc)
            else:
                clean.append(doc)

        if flagged and self._audit_sink is not None:
            self._audit_sink(
                OWASPAuditRecord(
                    risk_id=OWASPLLMRisk.LLM01_PROMPT_INJECTION,
                    event_type="injection_detected",
                    documents_affected=len(flagged),
                    injection_patterns_matched=sorted(patterns_seen),
                )
            )

        return clean, flagged
