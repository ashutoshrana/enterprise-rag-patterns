# Open research record (3 December 2026)

This repository is MIT-licensed open source. The note below is part of that
same grant: anyone may use, modify, and redistribute it. It is a research
record of what was checked, not a certification, legal opinion, or claim that
installing the package makes a deployment compliant.

The [Open Source Definition](https://opensource.org/osd) requires a license
that allows use, modification, and redistribution without a field-of-use
restriction. MIT is an OSI-approved license. `pyproject.toml` records it as
the SPDX expression `MIT`. Current setuptools rejects the older Trove
classifier `License :: OSI Approved :: MIT License` when that expression is
set (PEP 639), so the expression is the machine-readable license. There is
no contributor license agreement that asks for rights beyond MIT. Forks do
not need permission.

## Method

Primary pages and package metadata were read on 3 December 2026. The SDK
versions below were installed and executed; search summaries were not treated
as sufficient when a primary page or an install disagreed.

| Check | Source | Result used |
|---|---|---|
| Python 3.10 end of life | [Python Insider, 1 October 2026](https://blog.python.org/2026/10/python-31022-31117/) | 3.10.22 is the final 3.10 release. Floor is 3.11. |
| Haystack 3 behavior | [Haystack 3.0.0 release notes](https://haystack.deepset.ai/release-notes/3.0.0) and haystack-ai 3.5.0 | One `Pipeline` class, resources in `warm_up`, deserialization allowlist. This component opens no clients, so it has no `warm_up`. |
| Haystack package | PyPI haystack-ai 3.5.0 | `Requires-Python: >=3.11`. 2.20.0 still passes and stays the extra floor. |
| Agent hook point | haystack-ai 3.5.0 `Agent` docstring and `haystack.hooks` | `before_tool` runs before tools. Retrieved documents exist at `after_tool`. The hook is registered there. |
| LlamaIndex workflow | llama-index-core 0.13.0 and 0.14.26 | 0.14 removes `Workflow.send_event`, `stream_events`, and `add_workflows`. `Context.send_event` and `Context.store` remain. No `stepwise` method was present on 0.13 `Workflow`. |
| LangChain, MAF | langchain-core 1.9.0; agent-framework-core 1.26.0 | Both require Python >=3.11. MAF middleware is `process(context, call_next)` with a no-argument `call_next`. The distribution name is `agent-framework-core`, not `microsoft-agent-framework`. |
| OWASP 2026 list | [canonical 2026 README](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md) | Release date 4 August 2026. The project page is dated 3 August 2026. 2025 ids are kept. |
| EU AI Act dates | [Commission notice](https://digital-strategy.ec.europa.eu/en/news/ai-omnibus-enters-force) and Regulation (EU) 2026/1744 Article 113 | Annex III: 2 December 2027. Annex I: 2 August 2028. Public-authority transitional deadline: 2 August 2030. |
| ChromaDB | PyPI chromadb 1.5.9 vulnerability record | Includes CVE-2026-45829. Extra stays removed. |
| MAF dependency graph | `pip-audit` on agent-framework-core 1.26.0 after upgrading installer pip | No known vulnerabilities reported. That is not a claim the framework has no defects. |

## What the code does not claim

- Article 12's application date is not a log-retention period. Retention length, once the obligation applies, is Article 19 for providers and Article 26 for deployers of Regulation (EU) 2024/1689. The Omnibus text reviewed does not replace those articles.
- OWASP numbers are edition-specific. LLM08:2025 is vector and embedding weaknesses. LLM06:2025 is excessive agency.
- A Haystack allowlist entry, a workflow step, or a middleware class does not authenticate the caller. The host supplies the grant.
- DSPy's own PyPI record had no advisory. Its transitive graph was not cleared, so the extra stays removed.
- CrewAI, AutoGen, and Google ADK are not modules in this repository.

## How to repeat

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[test,langchain,haystack,llama-index,maf]' \
  'langchain-core==1.9.0' 'haystack-ai==3.5.0' \
  'llama-index-core==0.14.26' 'agent-framework-core==1.26.0'
HAYSTACK_TELEMETRY_ENABLED=false .venv/bin/pytest integration_tests tests/test_owasp_editions.py tests/test_haystack_agent_hook.py
```

Package version in this checkout remains 0.49.0. This note does not publish a release.
