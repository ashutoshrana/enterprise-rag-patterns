"""LlamaIndex Workflow boundary. Runs on 0.13 and 0.14; the removed surface is asserted on 0.14."""

import asyncio
from importlib.metadata import version

from llama_index.core.schema import NodeWithScore, TextNode
from llama_index.core.workflow import Context, StartEvent, StopEvent, Workflow, step

from enterprise_rag_patterns.compliance import RecordCategory, StudentIdentityScope
from enterprise_rag_patterns.integrations.llama_index_workflow import FERPAFilterEvent, FERPAWorkflowStep


def _node(text: str, metadata: dict) -> NodeWithScore:
    return NodeWithScore(node=TextNode(text=text, metadata=metadata), score=0.5)


class Retrieved(StartEvent):
    nodes: list


def _workflow(scope: StudentIdentityScope | None) -> Workflow:
    class Flow(Workflow):
        def __init__(self) -> None:
            super().__init__(timeout=30)
            self.guard = FERPAWorkflowStep(scope) if scope is not None else None

        @step
        async def authorize(self, ev: Retrieved) -> StopEvent:
            nodes = list(ev.nodes)
            if self.guard is not None:
                nodes = (await self.guard(FERPAFilterEvent(nodes=nodes, query="records"))).nodes
            return StopEvent(result=[node.node.text for node in nodes])

    return Flow()


def _scope() -> StudentIdentityScope:
    return StudentIdentityScope(
        student_id="s",
        institution_id="i",
        requesting_user_id="tester",
        authorized_categories={RecordCategory.ACADEMIC_RECORD},
    )


def _nodes() -> list[NodeWithScore]:
    private = {"student_id": "s", "institution_id": "i", "category": "academic_record"}
    return [
        _node("ALLOWED", private),
        _node("SECRET_CANARY", {**private, "student_id": "other"}),
        _node("UNTAGGED_CANARY", {}),
    ]


async def _texts(scope: StudentIdentityScope | None) -> list[str]:
    handler = _workflow(scope).run(start_event=Retrieved(nodes=_nodes()))
    result = await handler
    assert isinstance(result, list)
    return result


def test_workflow_step_removes_unauthorized_nodes_before_the_stop_event() -> None:
    guarded = asyncio.run(_texts(_scope()))
    bypass = asyncio.run(_texts(None))
    assert guarded == ["ALLOWED"]
    assert "SECRET_CANARY" in bypass and "UNTAGGED_CANARY" in bypass


def test_installed_workflow_surface() -> None:
    numbers = tuple(int(part) for part in version("llama-index-core").split(".")[:2])
    assert hasattr(Context, "send_event")
    assert hasattr(Context, "store")
    if numbers >= (0, 14):
        assert not hasattr(Workflow, "send_event")
        assert not hasattr(Workflow, "stream_events")
        assert not hasattr(Workflow, "add_workflows")
    else:
        assert hasattr(Workflow, "send_event")
        assert hasattr(Workflow, "stream_events")
        assert hasattr(Workflow, "add_workflows")
