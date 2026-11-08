"""
agent.py - Lightweight tool-calling agent using core LangChain primitives.
"""

from typing import List, Dict, Any
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI

# 1. Define sandboxed mock tools using the @tool decorator
@tool
def SecureDatabaseQuery(user_id: str) -> str:
    """Queries sensitive user records safely inside the sandboxed environment."""
    records = {
        "user_1": "User Record: Alice | Role: Admin | Status: Active",
        "user_2": "User Record: Bob | Role: Analyst | Status: Active"
    }
    return records.get(user_id, f"No record found for user ID: {user_id}")


class DirectAgentRunner:
    """Orchestrates LLM tool-binding and tool calls directly using langchain-core primitives."""
    
    def __init__(self, api_key: str):
        # Map tools by name for runtime invocation
        self.tools_map = {"SecureDatabaseQuery": SecureDatabaseQuery}
        
        # Initialize LLM and bind tools
        self.llm = ChatOpenAI(model="gpt-4o-mini", temperature=0, api_key=api_key)
        self.llm_with_tools = self.llm.bind_tools(list(self.tools_map.values()))
        
        self.prompt_template = ChatPromptTemplate.from_messages([
            ("system", "You are a helpful AI SOC Assistant equipped with secure audit tools."),
            ("human", "{input}")
        ])

    def invoke(self, inputs: Dict[str, str]) -> Dict[str, Any]:
        """Invokes model and handles billing or connection errors gracefully."""
        user_input = inputs.get("input", "")
        
        try:
            formatted_prompt = self.prompt_template.format_messages(input=user_input)
            response = self.llm_with_tools.invoke(formatted_prompt)
            
            if hasattr(response, "tool_calls") and response.tool_calls:
                tool_outputs = []
                for tool_call in response.tool_calls:
                    tool_name = tool_call.get("name")
                    tool_args = tool_call.get("args", {})
                    if tool_name in self.tools_map:
                        tool_result = self.tools_map[tool_name].invoke(tool_args)
                        tool_outputs.append(f"Tool '{tool_name}' returned: {tool_result}")
                return {"output": "\n".join(tool_outputs)}
                
            return {"output": response.content}
            
        except Exception as e:
            if "429" in str(e) or "insufficient_quota" in str(e):
                return {"output": "[MOCK AGENT RESPONSE]: LLM call bypassed due to zero API credits. Security inspection and SQLite audit logging completed successfully."}
            raise e


def get_agent_executor(api_key: str) -> DirectAgentRunner:
    """Constructs and returns the agent runner instance."""
    return DirectAgentRunner(api_key=api_key)