"""
regulations — Cross-industry RAG compliance patterns.

Each sub-module provides the RAG-layer primitives for a specific regulation or
compliance framework.  These modules address the retrieval and context-assembly
layer — they are not general-purpose compliance engines.

Available modules
-----------------
Regulatory / statutory:
- ``eu_ai_act``   — EU AI Act 2024/1689 Art. 12 tamper-evident audit log, Annex III risk
  classification, Art. 13 transparency disclosure.  HMAC-SHA256 signed records + hash chain.
- ``ferpa``       — FERPA 34 CFR § 99 (in parent: ``enterprise_rag_patterns.compliance``).
- ``gdpr``        — GDPR Articles 17, 32: right-to-erasure, data subject rights.
- ``glba``        — GLBA 15 U.S.C. § 6801 / Safeguards Rule 16 CFR § 314: NPI isolation,
  purpose limitation, marketing-role restriction (§ 314.3, § 314.4(e), § 314.4(i)).
- ``hipaa``       — HIPAA 45 CFR §§ 164.312(b), 164.502(b): ePHI minimum-necessary + audit.

IT audit / security frameworks:
- ``iso27001``    — ISO/IEC 27001:2022 ISMS Annex A CBAC: organization isolation,
  classification tier enforcement, role-based access (A.5.12, A.5.15, A.8.2, A.8.15).
- ``pci_dss``     — PCI DSS v4.0: merchant isolation, CHD category access control,
  PAN masking (Req 3.4, Req 7.2, Req 7.2.1, Req 10.2.1).
- ``soc2``        — SOC 2 Type II CBAC: tenant isolation, confidentiality tier enforcement,
  role-based access (TSC CC6.1, CC6.6, C1.1, CC7.2).

AI / technology governance:
- ``nist_ai_rmf`` — NIST AI RMF 1.0 + AI 600-1 GenAI Profile risk assessment.
- ``owasp_llm``   — OWASP LLM Top 10 2025 identifiers plus the 2026 catalog.

Cross-industry applicability
-----------------------------

| Regulation / Framework | Category      | Primary Sector      | RAG-Specific Control                        |
|------------------------|---------------|---------------------|---------------------------------------------|
| EU AI Act 2024/1689    | Regulatory    | EU / Global (AI)    | Art. 12 audit log, Annex III, transparency  |
| FERPA                  | Regulatory    | Education           | Student identity scoping, audit logging     |
| GDPR                   | Regulatory    | EU / Global         | Erasure, data subject rights, lineage       |
| GLBA Safeguards Rule   | Regulatory    | Finance / Insurance | NPI isolation, purpose / role restriction   |
| HIPAA                  | Regulatory    | Healthcare          | ePHI minimum-necessary, audit controls      |
| ISO/IEC 27001:2022     | IT Audit      | All sectors         | ISMS classification, org isolation, CBAC    |
| NIST AI RMF 1.0        | AI Governance | All sectors         | Risk assessment, confabulation scoring      |
| OWASP LLM Top 10       | AI Security   | Software / AI       | PII redaction, prompt injection scanning    |
| PCI DSS v4.0           | IT Audit      | Payments / Finance  | Merchant isolation, CHD CBAC, PAN masking   |
| SOC 2 Type II          | IT Audit      | SaaS / Enterprise   | Tenant isolation, CBAC, CC7.2 audit log     |
"""

from .eu_ai_act import (
    SYSTEM_AI_DISCLOSURE,
    AnnexIIICategory,
    EUAIActAuditLogger,
    EUAIActObligation,
    EUAIActRetrievalRecord,
    EUAIActRiskTier,
    HighRiskSystemClass,
    ObligationTiming,
    article_12_applies_from,
    article_12_obligations,
    classify_annex_iii_risk,
)
from .gdpr import ErasureAuditRecord, ErasureRequest, GDPRRAGPolicy
from .glba import GLBAAccessContext, GLBAAccessScope, GLBAAuditRecord, GLBAContextPolicy, GLBADataCategory
from .hipaa import HIPAAAccessScope, HIPAAAuditRecord, HIPAAContextPolicy, HIPAAPurpose
from .iso27001 import ISMSAccessContext, ISMSAuditRecord, ISMSClassification, ISMSContextPolicy
from .nist_ai_rmf import (
    AIRMFAuditRecord,
    AIRMFFunction,
    AIRMFRAGPolicy,
    AIRMFRetrievalRisk,
    AIRMFRiskLevel,
)
from .owasp_llm import (
    OWASP_LLM_2025_CATALOG,
    OWASP_LLM_2026_CATALOG,
    OWASP_LLM_CROSSWALK,
    OWASPAuditRecord,
    OWASPLLM2026Risk,
    OWASPLLMCatalogEntry,
    OWASPLLMCrosswalk,
    OWASPLLMRisk,
    OWASPPromptInjectionScanner,
    OWASPSensitiveDisclosureFilter,
    owasp_llm_name,
)
from .pci_dss import PCIAccessScope, PCIAuditRecord, PCIContextPolicy, PCIDataCategory
from .soc2 import (
    SOC2AccessContext,
    SOC2AuditRecord,
    SOC2ConfidentialityTier,
    SOC2ContextPolicy,
)

__all__ = [
    # EU AI Act
    "EUAIActRiskTier",
    "AnnexIIICategory",
    "HighRiskSystemClass",
    "ObligationTiming",
    "EUAIActObligation",
    "EUAIActRetrievalRecord",
    "EUAIActAuditLogger",
    "article_12_obligations",
    "article_12_applies_from",
    "classify_annex_iii_risk",
    "SYSTEM_AI_DISCLOSURE",
    # GDPR
    "ErasureRequest",
    "ErasureAuditRecord",
    "GDPRRAGPolicy",
    # GLBA Safeguards Rule
    "GLBADataCategory",
    "GLBAAccessContext",
    "GLBAAccessScope",
    "GLBAAuditRecord",
    "GLBAContextPolicy",
    # HIPAA
    "HIPAAAccessScope",
    "HIPAAAuditRecord",
    "HIPAAContextPolicy",
    "HIPAAPurpose",
    # ISO/IEC 27001:2022
    "ISMSClassification",
    "ISMSAccessContext",
    "ISMSAuditRecord",
    "ISMSContextPolicy",
    # NIST AI RMF
    "AIRMFRiskLevel",
    "AIRMFFunction",
    "AIRMFRetrievalRisk",
    "AIRMFAuditRecord",
    "AIRMFRAGPolicy",
    # OWASP LLM Top 10
    "OWASPLLMRisk",
    "OWASPLLM2026Risk",
    "OWASPLLMCatalogEntry",
    "OWASPLLMCrosswalk",
    "OWASP_LLM_2025_CATALOG",
    "OWASP_LLM_2026_CATALOG",
    "OWASP_LLM_CROSSWALK",
    "owasp_llm_name",
    "OWASPAuditRecord",
    "OWASPSensitiveDisclosureFilter",
    "OWASPPromptInjectionScanner",
    # PCI DSS v4.0
    "PCIDataCategory",
    "PCIAccessScope",
    "PCIAuditRecord",
    "PCIContextPolicy",
    # SOC 2 Type II
    "SOC2ConfidentialityTier",
    "SOC2AccessContext",
    "SOC2AuditRecord",
    "SOC2ContextPolicy",
]
