"""Outbound A2A: agent1 delegates to the FieldOps partner (PROJECT_SPEC.md Phase 5 task 8).

The current trace context rides as a traceparent header on the card fetch and on the message,
so the gateway can link the partner call to the task that caused it.
"""

import httpx
from a2a.client import A2ACardResolver, ClientCallContext, ClientConfig, create_client
from a2a.helpers import get_stream_response_text, new_text_message
from a2a.types import Role, SendMessageRequest

from agw.agent import tracing

FIELDOPS_URL = "https://fieldops.partner.example/"
TIMEOUT = 30.0


async def ask(text: str, base_url: str = FIELDOPS_URL) -> str:
    headers = tracing.inject()
    async with httpx.AsyncClient(timeout=TIMEOUT) as http:
        card = await A2ACardResolver(http, base_url).get_agent_card(
            http_kwargs={"headers": headers}
        )
        config = ClientConfig(streaming=False, httpx_client=http)
        async with await create_client(card, client_config=config) as client:
            request = SendMessageRequest(message=new_text_message(text, role=Role.ROLE_USER))
            context = ClientCallContext(service_parameters=headers)
            texts = [
                t
                async for resp in client.send_message(request, context=context)
                if (t := get_stream_response_text(resp))
            ]
    return texts[-1] if texts else "(the partner sent no text)"
