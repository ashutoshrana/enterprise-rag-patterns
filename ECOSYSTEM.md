# Ecosystem Coverage

This document matches the source tree and `pyproject.toml` as of the unreleased
checkout that still reports package version 0.49.0. It is a map of what this
package ships. It is not a certification, and a sister repository is not a
support commitment from this package.

---

## Vector Store Adapters

| Vector Store | Status | Adapter | Install | Notes |
|---|---|---|---|---|
| Pinecone | Implemented | `PineconeComplianceFilter` | `pinecone>=8.0.0` | Filter dict. Not a hosted-service certification. |
| Weaviate | Implemented | `WeaviateComplianceFilter` | `weaviate-client>=4.16.0`, `authlib>=1.9.1` | v4 client filters. The Authlib floor is part of the extra. |
| Qdrant | Implemented | `QdrantComplianceFilter` | `qdrant-client>=1.9.0` | `Filter` / `FieldCondition`. |
| pgvector | Implemented | `PGVectorComplianceFilter`, `PGVectorSQLAlchemyFilter` | No extra | SQL fragments and SQLAlchemy expressions. The caller executes them. |
| ChromaDB | Security quarantined | `ChromaComplianceFilter` remains importable | Extra removed | PyPI chromadb 1.5.9, checked 3 December 2026, lists pre-authentication code injection and authorization advisories (including CVE-2026-45829). Do not re-add the extra on that graph. |
| OpenSearch | Not in this package | — | — | No adapter module. |
| Redis | Not in this package | — | — | No adapter module. |

---

## Framework Integrations

| Framework | Status | Integration | Install | Notes |
|---|---|---|---|---|
| LlamaIndex | Implemented | `FERPANodePostprocessor`, `FERPAWorkflowStep` | `llama-index-core>=0.13.0` | Qualified current line: 0.14.26. The workflow step does not call `Workflow.send_event` or `stream_events`, which 0.14 removed from `Workflow`. |
| Haystack | Implemented | `FERPAHaystackFilter`, `FERPAHaystackRetrievalHook` | `haystack-ai>=2.20.0` | 2.20.0 remains the tested floor. 3.5.0 is the primary qualified line. Haystack 3 loads the pipeline component only when `enterprise_rag_patterns.integrations._haystack_component` is on the deserialization allowlist. The Agent hook is `after_tool` and exists only on Haystack 3. |
| LangChain | Implemented | `FERPAComplianceCallbackHandler`, `FERPAFilterRunnable` | `langchain-core>=1.3.3` | Qualified current line: 1.9.0. LCEL does not import `langchain.chains`. |
| Microsoft Agent Framework | Optional extra | `FERPAAgentMiddleware.as_native()` | `agent-framework-core>=1.26.0` via `[maf]` | Native `FunctionMiddleware`. Not included in `[all]`. `on_message` remains for the duck-typed hook. |
| DSPy | Security quarantined | `FERPADSPyRetriever`, `HIPAADSPyRetriever` | Extra removed | Modules remain. The package's own PyPI record showed no direct advisory on 3 December 2026; the transitive graph was not cleared, so the extra stays removed. |
| CrewAI | Not in this package | — | — | Earlier tables pointed at regulated-ai-governance. This package does not install or test CrewAI. |
| AutoGen | Not in this package | — | — | No adapter. Do not treat an archived upstream project as supported here. |
| Semantic Kernel, Pydantic AI, Google ADK | Not in this package | — | — | No modules in this repository. |

---

## Regulation Modules

These modules are RAG-layer helpers. They do not establish that a deployment
meets the named law.

| Module | Status | What it contains |
|---|---|---|
| `compliance.py` | Implemented | FERPA identity scope, retrieval filter, audit record |
| `regulations/gdpr.py` | Implemented | Erasure-oriented RAG helpers |
| `regulations/hipaa.py` | Implemented | ePHI minimum-necessary helpers |
| `regulations/glba.py` | Implemented | Safeguards-oriented access helpers |
| `regulations/eu_ai_act.py` | Implemented | Article 12 log record and Annex III classifier. Application dates follow Regulation (EU) 2026/1744: Annex III from 2 December 2027, Annex I from 2 August 2028 |
| `regulations/owasp_llm.py` | Implemented | 2025 risk ids plus the 2026 catalog and crosswalk |
| `regulations/nist_ai_rmf.py` | Implemented | NIST AI RMF-oriented retrieval risk helpers |
| `regulations/iso27001.py`, `pci_dss.py`, `soc2.py` | Implemented | Control-oriented access helpers for those frameworks |

---

## Install aggregates

`[all]` installs LlamaIndex, Haystack, LangChain, Pinecone, Weaviate, and Qdrant.
It does not install `[maf]`, and it does not install the quarantined DSPy or
ChromaDB stacks.
