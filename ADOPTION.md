# Usage and download metrics

## PyPI Downloads

Historical download figures recorded from [pypistats.org](https://pypistats.org/packages/enterprise-rag-patterns).

| Week of | Downloads |
|---------|-----------|
| 2026-04-13 | ~2,896 |
| 2026-04-20 | ~2,607 |

Download events do not establish unique users, independent adoption, or production installations. [PyPI Stats](https://pypistats.org/faqs) includes automated CI/CD downloads. As of 2026-11-14, pypistats reports 374 downloads in the last month (mirrors excluded).

## What the library is designed to do

`enterprise-rag-patterns` is a reference implementation library. It provides
patterns that an application can use to enforce configured retrieval policies
and record structured audit events before building a model prompt. See the
[example catalog](examples/) for sector-specific fixtures and the
[README](README.md#installation) for supported optional dependencies and their
limits. Native ChromaDB support is quarantined, as noted in the README.

A check after generation cannot keep a restricted document out of a prompt
the model already received. Apply the appropriate access checks before prompt
construction. The examples and tests are not evidence of production adoption,
and using the library does not establish regulatory compliance.

## Related Packages

- [regulated-ai-governance](https://pypi.org/project/regulated-ai-governance/) — Policy enforcement for AI agent frameworks (CrewAI, AutoGen, LangChain, Google ADK)
- [integration-automation-patterns](https://pypi.org/project/integration-automation-patterns/) — Enterprise integration and workflow orchestration patterns
- [ferpa-haystack](https://pypi.org/project/ferpa-haystack/) — Haystack-native FERPA document filter component
