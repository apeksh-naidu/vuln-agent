"""
Analysis Agent — Primary vulnerability analysis using LLM.
Uses temperature=0 for maximum accuracy and determinism.
"""

import json
from typing import Any
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from src.prompts import (
    ANALYSIS_SYSTEM_PROMPT,
    ANALYSIS_USER_PROMPT,
    REANALYSIS_SYSTEM_PROMPT,
    REANALYSIS_USER_PROMPT,
)


class AnalysisAgent:
    """Performs primary vulnerability analysis with LLM (temp=0 for accuracy)."""

    def __init__(self, api_key: str, model: str = "gemini-flash-lite-latest"):
        self.llm = ChatGoogleGenerativeAI(
            model=model,
            google_api_key=api_key,
            temperature=0,
        )
        self.model_name = model

    def analyze(
        self,
        normalized_data: list[dict[str, Any]],
        hitl_context: str = "",
    ) -> dict[str, Any]:
        """Run primary vulnerability analysis."""
        vuln_json = json.dumps(normalized_data, indent=2)
        user_content = ANALYSIS_USER_PROMPT.format(vulnerability_data=vuln_json)
        if hitl_context:
            user_content += (
                "\n\n## Operator Re-analysis Context\n"
                f"The human operator specifically flagged this concern:\n\"{hitl_context}\"\n"
                "Ensure your analysis directly addresses this point."
            )
        messages = [
            SystemMessage(content=ANALYSIS_SYSTEM_PROMPT),
            HumanMessage(content=user_content),
        ]

        response = self.llm.invoke(messages)
        return self._parse_response(response.content)

    def reanalyze(
        self,
        normalized_data: list[dict],
        previous_analysis: dict,
        validation_findings: dict,
        hitl_context: str = "",
    ) -> dict[str, Any]:
        """Re-analyze with corrections from the validator."""
        user_content = REANALYSIS_USER_PROMPT.format(
            vulnerability_data=json.dumps(normalized_data, indent=2),
            previous_analysis=json.dumps(previous_analysis, indent=2),
            validation_findings=json.dumps(validation_findings, indent=2),
        )
        if hitl_context:
            user_content += (
                "\n\n## Operator Re-analysis Context\n"
                f"The operator specifically requested re-analysis because:\n\"{hitl_context}\"\n"
                "Address this concern explicitly in your corrections."
            )
        messages = [
            SystemMessage(content=REANALYSIS_SYSTEM_PROMPT),
            HumanMessage(content=user_content),
        ]

        response = self.llm.invoke(messages)
        return self._parse_response(response.content)

    def _parse_response(self, content) -> dict[str, Any]:
        # Handled in new block
        if isinstance(content, list):
            content = "".join([c.get("text", "") if isinstance(c, dict) else str(c) for c in content])
        elif not isinstance(content, str):
            content = str(content)
        # Handled in new block
        cleaned = content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.split("\n")
            # Remove first and last lines (``` markers)
            lines = lines[1:] if lines[0].startswith("```") else lines
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines)
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            return {"error": "Failed to parse LLM response", "raw_response": content}
