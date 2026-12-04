# Public Roadmap

This page describes the library as it exists in source. The package version in
`pyproject.toml` is 0.50.0, released 2026-12-04; the notes below describe the
source tree at that release and are not a delivery schedule.

## What ships

- FERPA retrieval scope, vector-store filter builders (Pinecone, Weaviate,
  Qdrant, pgvector), and post-retrieval gates for Haystack, LangChain, and
  LlamaIndex.
- Regulation helpers for GDPR, HIPAA, GLBA, the EU AI Act, OWASP LLM Top 10
  (2025 ids and the 2026 catalog), NIST AI RMF, ISO 27001, PCI DSS, and SOC 2.
- A Microsoft Agent Framework retrieval middleware behind the `[maf]` extra
  (`agent-framework-core>=1.26.0`). It is optional and is not part of `[all]`.
- A Haystack 3 Agent `after_tool` hook. `before_tool` runs before a retrieval
  tool returns documents, so the grant is applied to the tool result.
- Haystack 2.20.0 remains the minimum native pipeline version. Haystack 3.5.0
  is the primary qualified line, including fresh-process deserialization under
  the allowlist.
- Python 3.11 is the floor. Python 3.10 is no longer declared or tested.

## Held back on purpose

- ChromaDB stays security quarantined. chromadb 1.5.9 on PyPI, checked
  3 December 2026, still lists code-injection and authorization advisories.
- DSPy stays security quarantined. A clean transitive-dependency audit was not
  produced in this change.
- CrewAI, AutoGen, Semantic Kernel, Pydantic AI, and Google ADK are not
  adapters in this repository. AutoGen is not a planned port.
- OpenSearch and Redis vector adapters are not started.

## Near-term work that would need its own review

- A fresh DSPy dependency audit before any extra is restored.
- Restack of release notes against the diff when the version is actually bumped.
  This checkout does not bump or publish the version.
