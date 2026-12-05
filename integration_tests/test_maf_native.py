"""Native Microsoft Agent Framework retrieval gate. Requires agent-framework-core."""

import asyncio
import json

import pytest

agent_framework = pytest.importorskip("agent_framework")
from agent_framework import Content, FunctionInvocationContext, FunctionTool  # noqa: E402

from enterprise_rag_patterns.compliance import RecordCategory, StudentIdentityScope
from enterprise_rag_patterns.integrations.maf import FERPAAgentMiddleware


def _scope() -> StudentIdentityScope:
    return StudentIdentityScope(
        student_id="S-1",
        institution_id="inst-a",
        requesting_user_id="agent",
        authorized_categories={RecordCategory.ACADEMIC_RECORD},
    )


def _documents() -> list[dict[str, str]]:
    return [
        {
            "student_id": "S-1",
            "institution_id": "inst-a",
            "category": "academic_record",
            "content": "ALLOWED",
        },
        {
            "student_id": "S-2",
            "institution_id": "inst-a",
            "category": "academic_record",
            "content": "SECRET_CANARY",
        },
        {"content": "UNTAGGED_CANARY"},
    ]


def _tool() -> FunctionTool:
    def retrieve(query: str) -> str:
        return query

    return FunctionTool(name="retrieve", description="retrieve records", func=retrieve)


def test_native_middleware_filters_document_results_and_bypass_keeps_canaries() -> None:
    middleware = FERPAAgentMiddleware(_scope()).as_native()
    documents = _documents()

    async def run() -> tuple[object, list[dict[str, str]]]:
        guarded = FunctionInvocationContext(function=_tool(), arguments={"query": "records"})

        async def call_next() -> None:
            guarded.result = list(documents)

        await middleware.process(guarded, call_next)
        return guarded.result, documents

    guarded_result, bypass_result = asyncio.run(run())
    assert isinstance(guarded_result, list)
    assert [doc["content"] for doc in guarded_result] == ["ALLOWED"]
    assert any(doc.get("content") == "SECRET_CANARY" for doc in bypass_result)


def test_native_middleware_filters_function_result_content() -> None:
    middleware = FERPAAgentMiddleware(_scope()).as_native()
    payload = json.dumps(_documents())

    async def run() -> str:
        context = FunctionInvocationContext(function=_tool(), arguments={})

        async def call_next() -> None:
            context.result = [Content.from_function_result(call_id="call-1", result=payload)]

        await middleware.process(context, call_next)
        assert isinstance(context.result, list)
        item = context.result[0]
        nested = item.items[0].text if item.items else ""
        return " ".join(part for part in (str(item.result), str(item.text), str(nested)) if part)

    text = asyncio.run(run())
    assert "ALLOWED" in text
    assert "SECRET_CANARY" not in text
    assert "UNTAGGED_CANARY" not in text


def test_native_middleware_raises_without_returning_the_canary() -> None:
    middleware = FERPAAgentMiddleware(_scope(), raise_on_violation=True).as_native()

    async def run() -> None:
        context = FunctionInvocationContext(function=_tool(), arguments={})

        async def call_next() -> None:
            context.result = _documents()

        await middleware.process(context, call_next)

    try:
        asyncio.run(run())
    except PermissionError as exc:
        assert "SECRET_CANARY" not in str(exc)
        assert "unauthorized" in str(exc)
    else:
        raise AssertionError("expected PermissionError")
