# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| 0.1.x   | No        |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues.**

To report a security vulnerability, please use the [GitHub Security Advisory](../../security/advisories/new) feature, or email the maintainer directly.

You should receive a response within 72 hours. If you do not, please follow up to ensure your message was received.

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Disclosure Policy

- We will confirm receipt within 72 hours
- We will provide an initial assessment within 7 days
- We aim to release a patch within 30 days of confirmed vulnerability
- We will coordinate with you on the disclosure timeline
- Credit will be given in the release notes unless you prefer anonymity

## Notes on Scope

This library implements **enterprise RAG patterns** for FERPA-regulated educational environments. The security surface is:
- Input validation in FERPA compliance filters (student_id, institution_id, pii detection fields)
- Audit record generation and log output — ensure no PII leaks into log lines
- Retrieval context boundaries — controls preventing cross-student data leakage in RAG pipelines
- Optional dependency imports (lazy import safety for LLM client libraries)

This library does **not** manage authentication, network access, or cryptography directly. Integrating applications are responsible for securing LLM API keys, vector store credentials, and user session management.

**FERPA Note:** If you discover a pattern in this library that could enable unauthorized disclosure of education records, treat it as a high-severity vulnerability and report immediately.

## Dependency quarantine for this release

DSPy and ChromaDB integrations are unsupported and security quarantined. Their optional installation extras and aggregate `all` membership are removed; adapter modules and existing APIs remain for compatibility. Do not interpret a pip unknown-extra warning as successful SDK installation. Existing environments can retain old SDK dependencies, so create a clean environment when adopting the supported installation paths.

Checked 3 December 2026: PyPI lists chromadb 1.5.9 with pre-authentication code injection and authorization advisories, including CVE-2026-45829. That is enough to keep the extra removed. DSPy 3.5.0 had no advisory on the project record itself; its transitive graph was not re-cleared, so the extra stays removed. This package does not ship CrewAI, AutoGen, or Google ADK.

`[maf]` is a separate optional extra for agent-framework-core 1.26.0. A clean environment with that version, after upgrading the installer out of the vulnerable pip 24.0 baseline, reported no known vulnerabilities from `pip-audit`. That scan is not a claim that the framework is free of defects. `[maf]` is not part of `[all]`.

Restore a quarantined extra only after identifying a compatible dependency graph, auditing that extra on Python 3.11 and 3.12 without CVE ignores, and running native boundary tests without counting skipped tests as support. Record package versions and unresolved findings. Dependency scanners report known advisories; a clear scan does not establish absence of vulnerabilities or deployment security. Third-party attribution, licenses and history are preserved.
