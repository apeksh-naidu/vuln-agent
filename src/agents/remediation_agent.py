"""
Remediation Agent — Generates creative, top-3 remediation strategies.
Uses a HIGHER temperature (0.7) for creative / innovative approaches
while still maintaining security-first thinking.
"""

import json
from typing import Any
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from src.prompts import REMEDIATION_SYSTEM_PROMPT, REMEDIATION_USER_PROMPT


class RemediationAgent:
    """Generates creative top-3 remediation strategies per vulnerability."""

    def __init__(self, api_key: str, model: str = "gemini-flash-lite-latest", temperature: float = 0.7):
        self.llm = ChatGoogleGenerativeAI(
            model=model,
            google_api_key=api_key,
            temperature=temperature,  # Higher temp for creative approaches
        )
        self.model_name = model
        self.temperature = temperature

    def generate_remediation(
        self,
        analysis_data: dict[str, Any],
        vulnerability_data: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Generate top-3 remediation strategies for each vulnerability."""
        messages = [
            SystemMessage(content=REMEDIATION_SYSTEM_PROMPT),
            HumanMessage(
                content=REMEDIATION_USER_PROMPT.format(
                    analysis_data=json.dumps(analysis_data, indent=2),
                    vulnerability_data=json.dumps(vulnerability_data, indent=2),
                )
            ),
        ]

        response = self.llm.invoke(messages)
        return self._parse_response(response.content)

    def _parse_response(self, content) -> dict[str, Any]:
        # Handled in new block
        if isinstance(content, list):
            content = "".join([c.get("text", "") if isinstance(c, dict) else str(c) for c in content])
        elif not isinstance(content, str):
            content = str(content)
        cleaned = content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.split("\n")
            lines = lines[1:] if lines[0].startswith("```") else lines
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines)
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            return {"error": "Failed to parse remediation response", "raw_response": content}
