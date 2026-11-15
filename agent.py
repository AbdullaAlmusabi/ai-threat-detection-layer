"""
agent.py - Lightweight tool-calling agent using core LangChain primitives.
"""

import time
from typing import Any, Callable, Dict, Mapping, Optional
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.tools import BaseTool, tool
from langchain_openai import ChatOpenAI

from detector import authorize_tool_call

ToolAuditCallback = Callable[
    [str, Dict[str, Any], str, str, float, Optional[str], Optional[str], Optional[str]],
    None,
]
ModelAuditCallback = Callable[
    [str, str, float, Optional[str], Optional[str], Optional[str]], None
]


def _secure_database_query(user_id: str) -> str:
    """Queries sensitive user records safely inside the sandboxed environment."""
    records = {
        "user_1": "User Record: Alice | Role: Admin | Status: Active",
        "user_2": "User Record: Bob | Role: Analyst | Status: Active"
    }
    return records.get(user_id, f"No record found for user ID: {user_id}")


SecureDatabaseQuery: BaseTool = tool("SecureDatabaseQuery")(_secure_database_query)


class DirectAgentRunner:
    """Orchestrates LLM tool-binding and tool calls directly using langchain-core primitives."""
    
    def __init__(self, api_key: str):
        self.model_name = "gpt-4o-mini"
        # Map tools by name for runtime invocation
        self.tools_map: Dict[str, BaseTool] = {
            "SecureDatabaseQuery": SecureDatabaseQuery
        }
        
        # Initialize LLM and bind tools
        self.llm = ChatOpenAI(model=self.model_name, temperature=0, api_key=api_key)
        self.llm_with_tools = self.llm.bind_tools(list(self.tools_map.values()))
        
        self.prompt_template = ChatPromptTemplate.from_messages([
            ("system", "You are a helpful AI SOC Assistant equipped with secure audit tools."),
            ("human", "{input}")
        ])

    def invoke(
        self,
        inputs: Dict[str, str],
        audit_tool_call: Optional[ToolAuditCallback] = None,
        audit_model_call: Optional[ModelAuditCallback] = None,
    ) -> Dict[str, Any]:
        """Invokes the model and authorizes each tool call before execution."""
        user_input = inputs.get("input", "")
        formatted_prompt = self.prompt_template.format_messages(input=user_input)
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
            tool_outputs = []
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
                    if audit_tool_call:
                        audit_tool_call(
                            name,
                            tool_args,
                            "blocked",
                            "blocked",
                            0,
                            reason,
                            None,
                            None,
                        )
                    tool_outputs.append(f"Tool call blocked: {reason}")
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
                if audit_tool_call:
                    audit_tool_call(
                        name,
                        tool_args,
                        "authorized",
                        "completed",
                        (time.perf_counter() - tool_started) * 1000,
                        str(tool_result),
                        None,
                        None,
                    )
                tool_outputs.append(f"Tool '{name}' returned: {tool_result}")
            return {"output": "\n".join(tool_outputs)}

        return {"output": response.content}


def get_agent_executor(api_key: str) -> DirectAgentRunner:
    """Constructs and returns the agent runner instance."""
    return DirectAgentRunner(api_key=api_key)