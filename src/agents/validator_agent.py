"""
Validator Agent — Validates the analysis output for accuracy and consistency.
Uses temperature=0 and a different prompt to critically review the analysis.
Can use the same or different LLM (configurable).
"""

import json
from typing import Any
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from src.prompts import VALIDATION_SYSTEM_PROMPT, VALIDATION_USER_PROMPT


class ValidatorAgent:
    """Validates vulnerability analysis output for accuracy."""

    def __init__(self, api_key: str, model: str = "gemini-flash-lite-latest"):
        self.llm = ChatGoogleGenerativeAI(
            model=model,
            google_api_key=api_key,
            temperature=0,
        )
        self.model_name = model
        self.max_retries = 2

    def validate(
        self,
        original_data: list[dict[str, Any]],
        analysis_report: dict[str, Any],
        validation_hints: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Validate an analysis report against the original data."""
        hints_json = (
            json.dumps(validation_hints, indent=2)
            if validation_hints
            else "No additional hints provided."
        )
        messages = [
            SystemMessage(content=VALIDATION_SYSTEM_PROMPT),
            HumanMessage(
                content=VALIDATION_USER_PROMPT.format(
                    original_data=json.dumps(original_data, indent=2),
                    analysis_report=json.dumps(analysis_report, indent=2),
                    validation_hints=hints_json,
                )
            ),
        ]

        response = self.llm.invoke(messages)
        result = self._parse_response(response.content)

        # Determine if re-analysis is needed
        result["needs_reanalysis"] = result.get("validation_status") == "failed"
        return result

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
            return {
                "error": "Failed to parse validation response",
                "raw_response": content,
                "validation_status": "failed",
                "needs_reanalysis": True,
            }
