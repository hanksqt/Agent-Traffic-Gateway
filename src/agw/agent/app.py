"""agent1's A2A server: the Corp Ops Agent card and JSON-RPC on / (PROJECT_SPEC.md 3.16)."""

from pathlib import Path

from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentProvider, AgentSkill
from starlette.applications import Starlette

from agw.agent.brains.base import Brain
from agw.agent.executor import Agent1Executor

HOST = "agent1.corp.internal"
URL = f"https://{HOST}/"

SKILLS = [
    AgentSkill(
        id="ticket-triage",
        name="Ticket triage",
        description="Looks up incident tickets and summarizes their status.",
        tags=["tickets", "incidents"],
        examples=["What is the status of ticket INC-1002?"],
    ),
    AgentSkill(
        id="kb-lookup",
        name="Knowledge base lookup",
        description="Searches and reads internal knowledge base documents.",
        tags=["kb", "documents"],
        examples=["Search the knowledge base for VPN."],
    ),
    AgentSkill(
        id="site-status-relay",
        name="Site status relay",
        description="Relays site status questions to the FieldOps partner.",
        tags=["status", "partner"],
        examples=["Ask fieldops for the status of site 4."],
    ),
]


def card(url: str = URL) -> AgentCard:
    return AgentCard(
        name="Corp Ops Agent",
        description="Corporate IT operations agent: tickets, documents and site status.",
        version="1.0.0",
        supported_interfaces=[
            AgentInterface(url=url, protocol_binding="JSONRPC", protocol_version="1.0")
        ],
        provider=AgentProvider(organization="Corp IT (lab)", url=url),
        capabilities=AgentCapabilities(streaming=True),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
        skills=SKILLS,
    )


def build_app(brain: Brain, url: str = URL, state_dir: Path | None = None) -> Starlette:
    agent_card = card(url)
    handler = DefaultRequestHandler(
        agent_executor=Agent1Executor(brain, state_dir),
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
    )
    routes = [
        *create_agent_card_routes(agent_card),
        *create_jsonrpc_routes(handler, rpc_url="/"),
    ]
    return Starlette(routes=routes)
