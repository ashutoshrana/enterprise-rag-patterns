"""Haystack Agent after_tool hook. State exists on 2.20; Agent.hooks starts in 3."""

import inspect
import json
from importlib.metadata import version

import pytest

from enterprise_rag_patterns.integrations.haystack_agent import FERPAHaystackRetrievalHook

pytest.importorskip("haystack.components.agents.state")
from haystack.components.agents.state.state import State  # noqa: E402
from haystack.components.agents.state.state_utils import merge_lists  # noqa: E402
from haystack.dataclasses import ChatMessage, ToolCall  # noqa: E402


def test_after_tool_hook_removes_canary_before_the_next_model_call() -> None:
    documents = [
        {"student_id": "s", "institution_id": "i", "category": "academic_record", "content": "ALLOWED"},
        {"student_id": "other", "institution_id": "i", "category": "academic_record", "content": "SECRET_CANARY"},
        {"content": "UNTAGGED_CANARY"},
    ]
    message = ChatMessage.from_tool(json.dumps(documents), origin=ToolCall(tool_name="retrieve", arguments={}))
    state = State(
        {"messages": {"type": list[ChatMessage], "handler": merge_lists}},
        {"messages": [message]},
    )
    hook = FERPAHaystackRetrievalHook("s", "i", {"academic_record"})
    hook.run(state)
    result = json.loads(state.data["messages"][0].tool_call_result.result)
    assert result == [documents[0]]
    bypass = json.loads(message.tool_call_result.result)
    assert any(item.get("content") == "SECRET_CANARY" for item in bypass)
    from haystack.components.agents import Agent

    accepts_hooks = "hooks" in inspect.signature(Agent.__init__).parameters
    assert accepts_hooks is (int(version("haystack-ai").split(".", 1)[0]) >= 3)
