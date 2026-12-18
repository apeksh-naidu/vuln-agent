"""
Cost Analysis Agent — Damage control and cost impact analysis.
Runs after the primary analysis to assess financial impact of vulnerabilities.
Uses temperature=0 for accuracy in cost estimates.
"""

import json
from typing import Any
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from src.prompts import COST_ANALYSIS_SYSTEM_PROMPT, COST_ANALYSIS_USER_PROMPT


class CostAnalysisAgent:
    """Analyzes financial impact: downtime costs, breach risk, early-patch ROI."""

    def __init__(self, api_key: str, model: str = "gemini-flash-lite-latest"):
        self.llm = ChatGoogleGenerativeAI(
            model=model,
            google_api_key=api_key,
            temperature=0,
        )
        self.model_name = model

    def analyze_costs(
        self,
        analysis_data: dict[str, Any],
        vulnerability_data: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Perform cost and damage analysis based on vulnerability analysis results."""
        messages = [
            SystemMessage(content=COST_ANALYSIS_SYSTEM_PROMPT),
            HumanMessage(
                content=COST_ANALYSIS_USER_PROMPT.format(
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
            return {"error": "Failed to parse cost analysis response", "raw_response": content}
