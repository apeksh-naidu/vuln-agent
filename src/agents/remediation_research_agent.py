"""
Remediation Research Agent — Deep searches historical outcomes of proposed remediation steps.
Uses Google Search grounding via the google-genai SDK to find real-world precedent,
known side effects, and documented benefits of each remediation approach.
"""

import json
import os
from typing import Any

from google import genai
from google.genai import types as genai_types

from src.prompts import REMEDIATION_RESEARCH_SYSTEM_PROMPT, REMEDIATION_RESEARCH_USER_PROMPT


class RemediationResearchAgent:
    """Searches historical outcomes for proposed remediation strategies using Google Search grounding."""

    def __init__(self, api_key: str, model: str = "gemini-2.0-flash"):
        self.client = genai.Client(api_key=api_key)
        # Use a model with strong search grounding support
        self.model_name = model
        self.search_tool = genai_types.Tool(
            google_search=genai_types.GoogleSearch()
        )

    def research_remediation(
        self,
        remediation_result: dict[str, Any],
        vulnerability_data: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Research historical outcomes for each vulnerability's remediation strategies."""
        strategies = remediation_result.get("strategies", [])
        if not strategies:
            return {"strategies": [], "error": None}

        researched_strategies = []
        for strategy in strategies:
            vuln_id = strategy.get("vuln_id", "unknown")
            title = strategy.get("title", "Unknown Vulnerability")
            approaches = strategy.get("approaches", [])

            if not approaches:
                researched_strategies.append({
                    "vuln_id": vuln_id,
                    "title": title,
                    "research": [],
                })
                continue

            # Build a research query for this vulnerability's approaches
            research_result = self._research_single_vulnerability(
                vuln_id, title, approaches, vulnerability_data
            )
            researched_strategies.append(research_result)

        return {"strategies": researched_strategies}

    def _research_single_vulnerability(
        self,
        vuln_id: str,
        title: str,
        approaches: list[dict[str, Any]],
        vulnerability_data: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Research a single vulnerability's remediation approaches via grounded search."""
        # Find matching CVEs from vulnerability data for better search context
        cves = []
        for vuln in vulnerability_data:
            if vuln.get("id") == vuln_id or vuln.get("title") == title:
                cves = vuln.get("cves", [])
                break

        approaches_text = json.dumps(approaches, indent=2)
        cve_context = f"Related CVEs: {', '.join(cves)}" if cves else "No specific CVEs identified"

        prompt = REMEDIATION_RESEARCH_USER_PROMPT.format(
            vuln_id=vuln_id,
            title=title,
            cve_context=cve_context,
            approaches=approaches_text,
        )

        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=genai_types.GenerateContentConfig(
                    system_instruction=REMEDIATION_RESEARCH_SYSTEM_PROMPT,
                    tools=[self.search_tool],
                    temperature=0,
                ),
            )

            parsed = self._parse_response(response.text)
            parsed["vuln_id"] = vuln_id
            parsed["title"] = title
            return parsed

        except Exception as e:
            return {
                "vuln_id": vuln_id,
                "title": title,
                "research": [],
                "error": f"Research failed: {str(e)}",
            }

    def _parse_response(self, content: str | None) -> dict[str, Any]:
        """Parse the LLM response, handling markdown wrapping."""
        if not content:
            return {"research": [], "error": "Empty response"}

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
            return {"research": [], "error": "Failed to parse research response", "raw_response": content}
