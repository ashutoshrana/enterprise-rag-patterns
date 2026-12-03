"""
integrations — Framework integration adapters for enterprise RAG compliance.

Provides compliance-aware bridge components for popular AI orchestration
frameworks.  All framework-specific imports are lazy so the package can be
installed without any framework dependency.

Available integrations
----------------------
- ``FERPADSPyRetriever``             — DSPy ≥ 2.5 retriever wrapper with FERPA scoping
- ``HIPAADSPyRetriever``             — DSPy ≥ 2.5 retriever wrapper with HIPAA minimum-necessary
- ``FERPANodePostprocessor``         — LlamaIndex 0.10+ ``BaseNodePostprocessor``
- ``FERPAWorkflowStep``              — LlamaIndex 0.12+ ``Workflow`` step (event-driven)
- ``FERPAFilterEvent``               — LlamaIndex Workflow event type
- ``FERPAHaystackFilter``            — Haystack 2.20+ and 3.x ``@component``
- ``FERPAHaystackRetrievalHook``     — Haystack 3 Agent ``after_tool`` hook
- ``FERPAComplianceCallbackHandler`` — LangChain callback handler (duck-typed)
- ``FERPAFilterRunnable``            — LangChain LCEL Runnable step
- ``make_ferpa_chain``               — LangChain LCEL chain factory
- ``FERPAAgentMiddleware``           — Microsoft Agent Framework retrieval middleware (``[maf]``)
"""

from .dspy import FERPADSPyRetriever, HIPAADSPyRetriever
from .haystack import FERPAHaystackFilter
from .haystack_agent import FERPAHaystackRetrievalHook, filter_retrieval_payload
from .langchain import FERPAComplianceCallbackHandler
from .langchain_lcel import FERPAFilterRunnable, make_ferpa_chain
from .llama_index import FERPANodePostprocessor
from .llama_index_workflow import FERPAFilterEvent, FERPAWorkflowStep
from .maf import FERPAAgentMiddleware

__all__ = [
    "FERPADSPyRetriever",
    "HIPAADSPyRetriever",
    "FERPANodePostprocessor",
    "FERPAWorkflowStep",
    "FERPAFilterEvent",
    "FERPAHaystackFilter",
    "FERPAHaystackRetrievalHook",
    "filter_retrieval_payload",
    "FERPAComplianceCallbackHandler",
    "FERPAFilterRunnable",
    "make_ferpa_chain",
    "FERPAAgentMiddleware",
]
