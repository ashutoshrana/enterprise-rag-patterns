"""Official OWASP LLM Top 10 identifiers for the 2025 and 2026 editions."""

from pathlib import Path

from enterprise_rag_patterns.regulations.owasp_llm import (
    OWASP_LLM_2025_CATALOG,
    OWASP_LLM_2026_CATALOG,
    OWASP_LLM_CROSSWALK,
    OWASPAuditRecord,
    OWASPLLM2026Risk,
    OWASPLLMRisk,
    owasp_llm_name,
)


def test_module_header_does_not_revive_retired_numbering() -> None:
    text = Path(owasp_llm_name.__code__.co_filename).read_text(encoding="utf-8")
    assert "LLM08 — Excessive Agency" not in text
    assert "Excessive Autonomy" not in text


def test_2025_enum_values_stay_stable() -> None:
    assert OWASPLLMRisk.LLM06_EXCESSIVE_AGENCY.value == "LLM06:2025"
    assert OWASPLLMRisk.LLM08_VECTOR_EMBEDDING_WEAKNESS.value == "LLM08:2025"
    assert OWASPLLMRisk.LLM02_SENSITIVE_DISCLOSURE.value == "LLM02:2025"
    assert len(OWASP_LLM_2025_CATALOG) == 10
    assert [entry.risk_id for entry in OWASP_LLM_2025_CATALOG] == [item.value for item in OWASPLLMRisk]


def test_2026_catalog_matches_the_published_list() -> None:
    assert [entry.risk_id for entry in OWASP_LLM_2026_CATALOG] == [item.value for item in OWASPLLM2026Risk]
    assert owasp_llm_name("LLM06:2025") == "Excessive Agency"
    assert owasp_llm_name("LLM08:2025") == "Vector and Embedding Weaknesses"
    assert owasp_llm_name("LLM02:2025") == "Sensitive Information Disclosure"
    assert owasp_llm_name("LLM03:2026") == "Excessive Agency"
    assert owasp_llm_name("LLM06:2026") == "Unbounded Consumption"
    assert owasp_llm_name("LLM08:2026") == "Hidden Context Exposure"
    assert owasp_llm_name("LLM09:2026") == "Vector and Embedding Weaknesses"
    assert owasp_llm_name("LLM02:2026") == "Sensitive Information Disclosure"


def test_crosswalk_keeps_topics_and_does_not_alias_hidden_context() -> None:
    by_topic = {row.topic: row for row in OWASP_LLM_CROSSWALK}
    assert by_topic["excessive_agency"].id_2025 == "LLM06:2025"
    assert by_topic["excessive_agency"].id_2026 == "LLM03:2026"
    assert by_topic["vector_and_embedding_weaknesses"].id_2026 == "LLM09:2026"
    assert by_topic["sensitive_information_disclosure"].id_2025 == "LLM02:2025"
    assert by_topic["system_prompt_leakage"].id_2026 is None
    assert by_topic["hidden_context_exposure"].id_2025 is None


def test_audit_record_edition_follows_the_risk_id() -> None:
    legacy = OWASPAuditRecord(
        risk_id=OWASPLLMRisk.LLM02_SENSITIVE_DISCLOSURE,
        event_type="pii_redacted",
        documents_affected=1,
    )
    current = OWASPAuditRecord(
        risk_id=OWASPLLM2026Risk.LLM09_VECTOR_EMBEDDING_WEAKNESS,
        event_type="embedding_flagged",
        documents_affected=1,
    )
    assert "OWASP_LLM_Top10_2025" in legacy.to_log_entry()
    assert "OWASP_LLM_Top10_2026" in current.to_log_entry()
    assert "LLM09:2026" in current.to_log_entry()
