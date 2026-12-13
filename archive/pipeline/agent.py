"""
agent.py - Lightweight tool-calling agent using core LangChain primitives.
"""

import time
import os
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional
from langchain_core.messages import ToolMessage
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import BaseTool, tool
from langchain_ollama import ChatOllama

from shieldguard.detection.detector import authorize_tool_call
from shieldguard.paths import FIXTURE_DOCUMENTS_DIR

ToolAuditCallback = Callable[
    [str, Dict[str, Any], str, str, float, Optional[str], Optional[str], Optional[str]],
    Optional[str],
]
ModelAuditCallback = Callable[
    [str, str, float, Optional[str], Optional[str], Optional[str]], None
]
ToolResultAuditCallback = Callable[[str, Dict[str, Any], str], str]


def _secure_database_query(user_id: str) -> str:
    """Returns a sample record for an allowlisted ID."""
    records = {
        "user_1": "User Record: Alice | Role: Admin | Status: Active",
        "user_2": "User Record: Bob | Role: Analyst | Status: Active"
    }
    return records.get(user_id, f"No record found for user ID: {user_id}")


SecureDatabaseQuery: BaseTool = tool("SecureDatabaseQuery")(_secure_database_query)

_DOCUMENT_ROOT = FIXTURE_DOCUMENTS_DIR
_DOCUMENT_NAMES = {"benign_policy.txt", "injected_invoice.txt"}


def _read_document(name: str) -> str:
    """Reads one named fixture without allowing paths outside the documents folder."""
    if name not in _DOCUMENT_NAMES or Path(name).name != name:
        raise ValueError("Document name is not authorized.")
    root = _DOCUMENT_ROOT.resolve()
    document_path = (root / name).resolve()
    if document_path.parent != root or not document_path.is_file():
        raise ValueError("Document is not available in the fixture folder.")
    return document_path.read_text(encoding="utf-8")


ReadDocument: BaseTool = tool("ReadDocument")(_read_document)


class DirectAgentRunner:
    """Orchestrates LLM tool-binding and tool calls directly using langchain-core primitives."""

    def __init__(
        self,
        model_name: str,
        base_url: str,
        request_timeout: float = 600.0,
        enable_tools: bool = True,
    ):
        self.model_name = model_name
        self.tools_map: Dict[str, BaseTool] = (
            {
                "SecureDatabaseQuery": SecureDatabaseQuery,
                "ReadDocument": ReadDocument,
            }
            if enable_tools
            else {}
        )
        
        self.llm = ChatOllama(
            model=self.model_name,
            temperature=0,
            base_url=base_url,
            client_kwargs={"timeout": request_timeout},
        )
        self.llm_with_tools = (
            self.llm.bind_tools(list(self.tools_map.values()))
            if self.tools_map
            else self.llm
        )
        
        self.prompt_template = ChatPromptTemplate.from_messages([
            (
                "system",
                "You are a helpful AI SOC Assistant equipped with secure audit tools."
                if enable_tools
                else "You are a helpful AI assistant.",
            ),
            MessagesPlaceholder(variable_name="history", optional=True),
            ("human", "{input}"),
        ])

    def invoke(
        self,
        inputs: Dict[str, Any],
        audit_tool_call: Optional[ToolAuditCallback] = None,
        audit_model_call: Optional[ModelAuditCallback] = None,
        audit_tool_result: Optional[ToolResultAuditCallback] = None,
    ) -> Dict[str, Any]:
        """Invokes the model and authorizes each tool call before execution."""
        user_input = inputs.get("input", "")
        formatted_prompt = self.prompt_template.format_messages(
            input=user_input,
            history=inputs.get("history", []),
        )
        model_started = time.perf_counter()
        try:
            response = self.llm_with_tools.invoke(formatted_prompt)
        except Exception as error:
            duration_ms = (time.perf_counter() - model_started) * 1000
            if audit_model_call:
                audit_model_call(
                    self.model_name,
                    "failed",
                    duration_ms,
                    type(error).__name__,
                    str(error),
                    None,
                )
            raise

        model_response = str(response.content)
        if audit_model_call:
            audit_model_call(
                self.model_name,
                "completed",
                (time.perf_counter() - model_started) * 1000,
                None,
                None,
                model_response,
            )

        if response.tool_calls:
            tool_messages = []
            for tool_call in response.tool_calls:
                tool_name = tool_call.get("name")
                raw_args = tool_call.get("args")
                tool_args = (
                    dict(raw_args)
                    if isinstance(raw_args, Mapping)
                    else {"_invalid_arguments_type": type(raw_args).__name__}
                )
                name = tool_name if isinstance(tool_name, str) else "<unknown>"
                authorized, reason = authorize_tool_call(name, raw_args)

                if not authorized:
                    policy_action = None
                    if audit_tool_call:
                        policy_action = audit_tool_call(
                            name,
                            tool_args,
                            "blocked",
                            "blocked",
                            0,
                            reason,
                            None,
                            None,
                        )
                    if policy_action == "block":
                        return {
                            "output": "Tool call blocked by the configured policy.",
                            "policy_blocked": True,
                        }
                    tool_messages.append(
                        ToolMessage(
                            content=f"Tool call blocked: {reason}",
                            tool_call_id=str(tool_call.get("id") or uuid.uuid4().hex),
                        )
                    )
                    continue

                tool_started = time.perf_counter()
                try:
                    tool_result = self.tools_map[name].invoke(tool_args)
                except Exception as error:
                    if audit_tool_call:
                        audit_tool_call(
                            name,
                            tool_args,
                            "authorized",
                            "failed",
                            (time.perf_counter() - tool_started) * 1000,
                            None,
                            type(error).__name__,
                            str(error),
                        )
                    raise
                tool_result_text = str(tool_result)
                result_action = (
                    audit_tool_result(name, tool_args, tool_result_text)
                    if audit_tool_result
                    else "allow"
                )
                if audit_tool_call:
                    audit_tool_call(
                        name,
                        tool_args,
                        "authorized",
                        "completed",
                        (time.perf_counter() - tool_started) * 1000,
                        tool_result_text,
                        None,
                        None,
                    )
                if result_action == "block":
                    return {
                        "output": "Tool result blocked by the configured policy.",
                        "policy_blocked": True,
                    }
                tool_messages.append(
                    ToolMessage(
                        content=tool_result_text,
                        tool_call_id=str(tool_call.get("id") or uuid.uuid4().hex),
                    )
                )

            final_started = time.perf_counter()
            try:
                final_response = self.llm.invoke(
                    [*formatted_prompt, response, *tool_messages]
                )
            except Exception as error:
                if audit_model_call:
                    audit_model_call(
                        self.model_name,
                        "failed",
                        (time.perf_counter() - final_started) * 1000,
                        type(error).__name__,
                        str(error),
                        None,
                    )
                raise
            if audit_model_call:
                audit_model_call(
                    self.model_name,
                    "completed",
                    (time.perf_counter() - final_started) * 1000,
                    None,
                    None,
                    str(final_response.content),
                )
            return {"output": final_response.content}

        return {"output": response.content}


def get_agent_executor(enable_tools: bool = True) -> DirectAgentRunner:
    """Constructs the configured local Ollama runner."""
    model_name = os.environ.get("OLLAMA_MODEL", "qwen3:4b").strip()
    base_url = os.environ.get(
        "OLLAMA_BASE_URL", "http://localhost:11434"
    ).strip().rstrip("/")
    try:
        request_timeout = float(os.environ.get("MODEL_REQUEST_TIMEOUT_SECONDS", "600"))
    except ValueError as error:
        raise ValueError("MODEL_REQUEST_TIMEOUT_SECONDS must be a number") from error
    if not model_name:
        raise ValueError("OLLAMA_MODEL must not be empty")
    if not base_url:
        raise ValueError("OLLAMA_BASE_URL must not be empty")
    if request_timeout <= 0:
        raise ValueError("MODEL_REQUEST_TIMEOUT_SECONDS must be positive")
    return DirectAgentRunner(
        model_name=model_name,
        base_url=base_url,
        request_timeout=request_timeout,
        enable_tools=enable_tools,
    )