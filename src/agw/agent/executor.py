"""agent1's A2A executor: one task, one span, one brain run (PROJECT_SPEC.md Phase 5 task 7)."""

import logging
from collections.abc import Mapping

from a2a.helpers import (
    get_message_text,
    new_task_from_user_message,
    new_text_message,
    new_text_part,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.tasks import TaskUpdater
from opentelemetry.trace import SpanKind

from agw.agent import a2a_out, tracing
from agw.agent.brains.base import Brain, Step
from agw.agent.mcp_tools import Toolbox

log = logging.getLogger(__name__)


async def run_task(text: str, brain: Brain) -> tuple[str, list[Step], dict[str, str]]:
    """Run a brain with a fresh toolbox. Call inside a span so MCP calls carry traceparent."""
    async with Toolbox(delegate=a2a_out.ask) as box:
        answer, steps = await brain.run(text, box)
        return answer, steps, dict(box.unavailable)


def inbound_headers(context: RequestContext) -> Mapping[str, str]:
    call = context.call_context
    headers = call.state.get("headers") if call is not None else None
    return headers if isinstance(headers, Mapping) else {}


class Agent1Executor(AgentExecutor):
    def __init__(self, brain: Brain) -> None:
        self.brain = brain

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        if context.message is None:
            raise ValueError("agent1: request without a message")
        text = get_message_text(context.message)
        task = context.current_task or new_task_from_user_message(context.message)
        await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        parent = tracing.extract(inbound_headers(context))
        with tracing.tracer().start_as_current_span(
            "a2a.task", context=parent, kind=SpanKind.SERVER
        ):
            await updater.start_work()
            try:
                answer, steps, _ = await run_task(text, self.brain)
            except Exception as e:  # the task fails, the server keeps serving
                log.exception("task %s failed", task.id)
                await updater.failed(
                    new_text_message(
                        f"agent1 could not finish the task: {type(e).__name__}",
                        context_id=task.context_id,
                        task_id=task.id,
                    )
                )
                return
            log.info(
                "task %s done, trace %s, tools %s",
                task.id,
                tracing.current_trace_id(),
                [s.tool for s in steps],
            )
            await updater.add_artifact([new_text_part(answer)], name="answer")
            await updater.complete()

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        if context.task_id and context.context_id:
            await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()
