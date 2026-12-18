"""
LangGraph-based Agentic Workflow for Vulnerability Patch Management.

Graph Flow:
  normalize → analyze → validate → [pass: cost_analysis] / [fail: reanalyze → validate]
  cost_analysis → remediation → human_review → end

Features:
  - Reactive: Validation failures trigger automatic re-analysis
  - HITL: Human-in-the-loop at the decision point
  - Escalation: Knows when to escalate vs. proceed autonomously
  - Dashboard integration via status callbacks
"""

import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, TypedDict, Annotated
from langgraph.graph import StateGraph, END

from src.normalizer import TenableNormalizer
from src.sanitizer import InputSanitizer
from src.agents.analysis_agent import AnalysisAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.cost_analysis_agent import CostAnalysisAgent
from src.agents.remediation_agent import RemediationAgent
from src.agents.remediation_research_agent import RemediationResearchAgent


class WorkflowCancelledError(Exception):
    """Raised when the workflow has been cancelled via /api/cancel."""


class AgentState(TypedDict):
    """State object passed through the LangGraph workflow."""
    # Input
    raw_tenable_data: list[dict]
    # Normalized
    normalized_data: list[dict]
    # Analysis
    analysis_result: dict
    # Validation
    validation_result: dict
    validation_attempts: int
    # Cost analysis
    cost_analysis_result: dict
    # Remediation
    remediation_result: dict
    # Remediation Research
    remediation_research_result: dict
    # Validation hints (scanner signals extracted during normalization)
    validation_hints: list
    # Human reanalysis context — operator's "why" injected into analysis prompts
    hitl_reanalysis_context: str
    # HITL
    human_decision: str
    human_feedback: str
    # Status
    current_stage: str
    error: str | None
    # Metadata
    run_id: str
    timestamps: dict


class VulnAgentWorkflow:
    """Orchestrates the full vulnerability patch management pipeline."""

    MAX_VALIDATION_RETRIES = 2

    def __init__(
        self,
        api_key: str,
        model: str = "gemini-flash-lite-latest",
        validator_model: str | None = None,
        remediation_temperature: float = 0.7,
        status_callback=None,
        cancel_event=None,
    ):
        self.api_key = api_key
        self.model = model
        self.validator_model = validator_model or model
        self.remediation_temperature = remediation_temperature
        self.status_callback = status_callback
        self.cancel_event = cancel_event

        # Initialize components
        self.normalizer = TenableNormalizer()
        self.sanitizer = InputSanitizer()
        self.analysis_agent = AnalysisAgent(api_key, model)
        self.validator_agent = ValidatorAgent(api_key, self.validator_model)
        self.cost_agent = CostAnalysisAgent(api_key, model)
        self.remediation_agent = RemediationAgent(
            api_key, model, remediation_temperature
        )
        self.research_agent = RemediationResearchAgent(
            api_key, model="gemini-2.0-flash"
        )

        # Build the graph
        self.graph = self._build_graph()

    def _emit_status(self, stage: str, message: str, details: dict | None = None):
        """Emit status updates for the dashboard."""
        if self.cancel_event and self.cancel_event.is_set():
            raise WorkflowCancelledError("Workflow cancelled by user")
        status = {
            "stage": stage,
            "message": message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "details": details or {},
        }
        if self.status_callback:
            self.status_callback(status)

    # ── Helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _collect_leaves(d: dict, prefix: str = "") -> dict[str, str]:
        """Flatten nested dict to {dotted.key: str(value)} for leaf values."""
        out: dict[str, str] = {}
        if isinstance(d, dict):
            for k, v in d.items():
                full = f"{prefix}.{k}" if prefix else k
                if isinstance(v, (str, int, float, bool)):
                    out[full] = str(v)
                elif isinstance(v, list):
                    out[full] = str(v)
                else:
                    out.update(VulnAgentWorkflow._collect_leaves(v, full))
        return out

    @staticmethod
    def _build_normalization_diff(
        raw_data: list[dict], normalized: list[dict],
    ) -> list[dict]:
        """Build a lightweight per-vuln diff: extracted / dropped / computed."""
        skip = {"", "0", "0.0", "False", "Unknown", "unknown", "None", "[]"}
        diffs: list[dict] = []
        for raw_item, norm_item in zip(raw_data[:10], normalized[:10]):
            raw_vals = VulnAgentWorkflow._collect_leaves(raw_item)
            norm_vals = VulnAgentWorkflow._collect_leaves(norm_item)
            raw_set = {v for v in raw_vals.values() if v not in skip}
            norm_set = {v for v in norm_vals.values() if v not in skip}

            extracted = [
                {"field": k, "value": str(v)[:70]}
                for k, v in sorted(raw_vals.items())
                if v in norm_set and v not in skip
            ]
            dropped = [
                {"field": k, "value": str(v)[:70]}
                for k, v in sorted(raw_vals.items())
                if v not in norm_set and v not in skip
            ]
            computed = [
                {"field": k, "value": str(v)[:70]}
                for k, v in sorted(norm_vals.items())
                if k not in ("id", "source") and v not in raw_set and v not in skip
            ]
            diffs.append({
                "title": norm_item.get("title", "Unknown")[:45],
                "extracted": extracted,
                "dropped": dropped,
                "computed": computed,
            })
        return diffs

    # ── Graph Nodes ──────────────────────────────────────────────────

    def normalize_node(self, state: AgentState) -> dict:
        """Node: Normalize raw data — auto-detects format (Tenable.io, Classic, or any JSON)."""
        self._emit_status("normalizing", "Auto-detecting input format and normalizing...")

        raw = state["raw_tenable_data"]

        # Validate input (redundant safety check — sanitizer already ran in app.py)
        check = self.sanitizer.validate_json_input(raw)
        if not check["valid"]:
            self._emit_status("error", f"Input validation failed: {check['error']}")
            return {
                "error": check["error"],
                "current_stage": "error",
                "timestamps": {
                    **state.get("timestamps", {}),
                    "normalize_error": datetime.now(timezone.utc).isoformat(),
                },
            }

        # Detect format for the first item to report what the agent found
        if raw:
            fmt = self.normalizer._detect_format(raw[0])
            fmt_labels = {
                "tenable_io": "Tenable.io Vulnerability Export",
                "tenable_classic": "Tenable Classic / Nessus",
                "generic": "Unknown format (generic extraction)",
            }
            self._emit_status(
                "normalizing",
                f"Detected format: {fmt_labels.get(fmt, fmt)} — normalizing {len(raw)} findings...",
                {"format": fmt, "count": len(raw)},
            )

        normalized = self.normalizer.normalize(raw)
        validation_hints = self.normalizer.extract_validation_hints(normalized)

        # Build a lightweight preview (cap at 5 items, trim heavy fields)
        preview = []
        for v in normalized[:5]:
            preview.append({
                "id": v.get("id"),
                "title": v.get("title"),
                "severity": v.get("severity"),
                "cvss_v3_score": v.get("cvss_v3_score"),
                "cves": v.get("cves", [])[:3],
                "hostname": v.get("asset", {}).get("hostname"),
                "os": v.get("asset", {}).get("os"),
                "source": v.get("source"),
            })

        # Build per-vuln normalization diff for the dashboard
        norm_diff = self._build_normalization_diff(raw, normalized)

        self._emit_status(
            "normalized",
            f"Normalized {len(normalized)} vulnerabilities",
            {"count": len(normalized), "preview": preview, "total": len(normalized), "diff": norm_diff},
        )

        return {
            "normalized_data": normalized,
            "validation_hints": validation_hints,
            "current_stage": "normalized",
            "timestamps": {
                **state.get("timestamps", {}),
                "normalized_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def analyze_node(self, state: AgentState) -> dict:
        """Node: Run primary LLM analysis."""
        if state.get("error"):
            return state

        self._emit_status(
            "analyzing",
            "LLM analyzing vulnerabilities (temp=0 for accuracy)...",
            {"model": self.model, "temperature": 0},
        )

        try:
            result = self.analysis_agent.analyze(
                state["normalized_data"],
                hitl_context=state.get("hitl_reanalysis_context", ""),
            )
        except Exception as e:
            self._emit_status("error", f"Analysis failed: {str(e)}")
            return {
                "error": f"Analysis agent error: {str(e)}",
                "current_stage": "error",
            }

        if "error" in result:
            self._emit_status("error", f"Analysis parse error: {result['error']}")
            return {"error": result["error"], "current_stage": "error"}

        self._emit_status("analysis_complete", "Primary analysis complete", {
            "summary": result.get("summary"),
            "priority_ranking": result.get("priority_ranking", [])[:5],
            "impact_assessment": result.get("impact_assessment"),
            "model": self.model,
        })
        return {
            "analysis_result": result,
            "current_stage": "analysis_complete",
            "timestamps": {
                **state.get("timestamps", {}),
                "analyzed_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def validate_node(self, state: AgentState) -> dict:
        """Node: Validate the analysis for accuracy."""
        if state.get("error"):
            return state

        attempts = state.get("validation_attempts", 0) + 1
        self._emit_status(
            "validating",
            f"Validation agent reviewing analysis (attempt {attempts})...",
            {"attempt": attempts, "model": self.validator_model},
        )

        try:
            result = self.validator_agent.validate(
                state["normalized_data"],
                state["analysis_result"],
                state.get("validation_hints", []),
            )
        except Exception as e:
            self._emit_status("error", f"Validation failed: {str(e)}")
            return {
                "error": f"Validator agent error: {str(e)}",
                "current_stage": "error",
            }

        status = result.get("validation_status", "failed")
        self._emit_status(
            "validation_complete",
            f"Validation result: {status} (confidence: {result.get('overall_confidence', 'N/A')})",
            {
                "status": status,
                "confidence": result.get("overall_confidence"),
                "checks": result.get("checks", []),
                "summary": result.get("summary"),
                "model": self.validator_model,
            },
        )

        return {
            "validation_result": result,
            "validation_attempts": attempts,
            "current_stage": "validation_complete",
            "timestamps": {
                **state.get("timestamps", {}),
                f"validated_at_{attempts}": datetime.now(timezone.utc).isoformat(),
            },
        }

    def reanalyze_node(self, state: AgentState) -> dict:
        """Node: Re-analyze with corrections from validation."""
        self._emit_status(
            "reanalyzing",
            "Re-analyzing with validation corrections...",
            {"attempt": state.get("validation_attempts", 0)},
        )

        try:
            result = self.analysis_agent.reanalyze(
                state["normalized_data"],
                state["analysis_result"],
                state["validation_result"],
                hitl_context=state.get("hitl_reanalysis_context", ""),
            )
        except Exception as e:
            self._emit_status("error", f"Re-analysis failed: {str(e)}")
            return {
                "error": f"Re-analysis error: {str(e)}",
                "current_stage": "error",
            }

        self._emit_status("reanalysis_complete", "Corrected analysis complete")
        return {
            "analysis_result": result,
            "current_stage": "reanalysis_complete",
        }

    def cost_analysis_node(self, state: AgentState) -> dict:
        """Node: Run cost/damage analysis."""
        if state.get("error"):
            return state

        self._emit_status(
            "cost_analyzing",
            "Damage control agent analyzing costs & production impact...",
        )

        try:
            result = self.cost_agent.analyze_costs(
                state["analysis_result"], state["normalized_data"]
            )
        except Exception as e:
            self._emit_status("error", f"Cost analysis failed: {str(e)}")
            return {
                "error": f"Cost analysis error: {str(e)}",
                "current_stage": "error",
            }

        self._emit_status("cost_analysis_complete", "Cost & impact analysis complete")
        return {
            "cost_analysis_result": result,
            "current_stage": "cost_analysis_complete",
            "timestamps": {
                **state.get("timestamps", {}),
                "cost_analyzed_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def remediation_node(self, state: AgentState) -> dict:
        """Node: Generate creative remediation strategies (higher temp)."""
        if state.get("error"):
            return state

        self._emit_status(
            "generating_remediation",
            f"Remediation agent generating top-3 strategies (temp={self.remediation_temperature})...",
            {"temperature": self.remediation_temperature},
        )

        try:
            result = self.remediation_agent.generate_remediation(
                state["analysis_result"], state["normalized_data"]
            )
        except Exception as e:
            self._emit_status("error", f"Remediation generation failed: {str(e)}")
            return {
                "error": f"Remediation error: {str(e)}",
                "current_stage": "error",
            }

        self._emit_status("remediation_complete", "Remediation strategies generated")
        return {
            "remediation_result": result,
            "current_stage": "remediation_complete",
            "timestamps": {
                **state.get("timestamps", {}),
                "remediation_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def remediation_research_node(self, state: AgentState) -> dict:
        """Node: Deep search historical outcomes of proposed remediation steps."""
        if state.get("error"):
            return state

        self._emit_status(
            "deep_searching",
            "Deep searching historical outcomes of remediation strategies...",
            {"info": "Checking prior applications, side effects & benefits"},
        )

        try:
            result = self.research_agent.research_remediation(
                state["remediation_result"], state["normalized_data"]
            )
        except Exception as e:
            self._emit_status("deep_search_complete", f"Research partially failed: {str(e)}")
            return {
                "remediation_research_result": {"strategies": [], "error": str(e)},
                "current_stage": "awaiting_human",
                "timestamps": {
                    **state.get("timestamps", {}),
                    "research_at": datetime.now(timezone.utc).isoformat(),
                },
            }

        self._emit_status("deep_search_complete", "Historical research complete")
        return {
            "remediation_research_result": result,
            "current_stage": "awaiting_human",
            "timestamps": {
                **state.get("timestamps", {}),
                "research_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def human_review_node(self, state: AgentState) -> dict:
        """Node: Await and process human decision."""
        self._emit_status(
            "awaiting_human",
            "Analysis complete. Awaiting human decision...",
        )
        # In the notebook/dashboard flow, we pause here.
        # The human_decision is injected by the caller.
        return {
            "current_stage": "awaiting_human",
        }

    # ── Routing Logic ────────────────────────────────────────────────

    def should_reanalyze(self, state: AgentState) -> str:
        """Route after validation: reanalyze or proceed to cost analysis."""
        if state.get("error"):
            return "end"

        validation = state.get("validation_result", {})
        attempts = state.get("validation_attempts", 0)
        status = validation.get("validation_status", "failed")

        if status == "failed" and attempts < self.MAX_VALIDATION_RETRIES:
            return "reanalyze"
        elif status == "failed" and attempts >= self.MAX_VALIDATION_RETRIES:
            # Escalate — too many failures, proceed with warnings
            self._emit_status(
                "escalation",
                "MAX validation retries reached. Proceeding with warnings. Human review recommended.",
                {"attempts": attempts},
            )
            return "cost_analysis"
        else:
            return "cost_analysis"

    # ── Build Graph ──────────────────────────────────────────────────

    def _build_graph(self) -> StateGraph:
        graph = StateGraph(AgentState)

        # Add nodes
        graph.add_node("normalize", self.normalize_node)
        graph.add_node("analyze", self.analyze_node)
        graph.add_node("validate", self.validate_node)
        graph.add_node("reanalyze", self.reanalyze_node)
        graph.add_node("cost_analysis", self.cost_analysis_node)
        graph.add_node("remediation", self.remediation_node)
        graph.add_node("remediation_research", self.remediation_research_node)
        graph.add_node("human_review", self.human_review_node)

        # Set entry point
        graph.set_entry_point("normalize")

        # Edges
        graph.add_edge("normalize", "analyze")
        graph.add_edge("analyze", "validate")
        graph.add_conditional_edges(
            "validate",
            self.should_reanalyze,
            {
                "reanalyze": "reanalyze",
                "cost_analysis": "cost_analysis",
                "end": END,
            },
        )
        graph.add_edge("reanalyze", "validate")
        graph.add_edge("cost_analysis", "remediation")
        graph.add_edge("remediation", "remediation_research")
        graph.add_edge("remediation_research", "human_review")
        graph.add_edge("human_review", END)

        return graph.compile()

    # ── Public API ───────────────────────────────────────────────────

    def run(self, raw_tenable_data: list[dict], hitl_context: str = "") -> AgentState:
        """Execute the full workflow."""
        initial_state: AgentState = {
            "raw_tenable_data": raw_tenable_data,
            "normalized_data": [],
            "analysis_result": {},
            "validation_result": {},
            "validation_attempts": 0,
            "cost_analysis_result": {},
            "remediation_result": {},
            "remediation_research_result": {},
            "validation_hints": [],
            "hitl_reanalysis_context": hitl_context,
            "human_decision": "",
            "human_feedback": "",
            "current_stage": "starting",
            "error": None,
            "run_id": str(uuid.uuid4()),
            "timestamps": {
                "started_at": datetime.now(timezone.utc).isoformat(),
            },
        }

        self._emit_status("starting", f"Workflow started (run_id: {initial_state['run_id']})")

        result = self.graph.invoke(initial_state)
        result["timestamps"]["completed_at"] = datetime.now(timezone.utc).isoformat()

        self._emit_status("complete", "Workflow complete")
        return result

    def process_human_decision(self, state: AgentState, decision: str) -> dict:
        """Process a human decision after the workflow pauses."""
        sanitized = self.sanitizer.sanitize_hitl_input(decision)
        if not sanitized["safe"]:
            return {
                "accepted": False,
                "reason": sanitized["reason"],
            }

        # Check if it's a reanalysis request
        reanalysis_check = self.sanitizer.validate_reanalysis_request(
            sanitized["cleaned_input"]
        )

        if reanalysis_check.get("is_reanalysis"):
            if reanalysis_check.get("needs_justification"):
                return {
                    "accepted": False,
                    "needs_input": True,
                    "message": reanalysis_check["message"],
                }
            if not reanalysis_check.get("approved"):
                return {
                    "accepted": False,
                    "reason": reanalysis_check["message"],
                }
            # Approved reanalysis — re-run the workflow
            return {
                "accepted": True,
                "action": "reanalyze",
                "justification": reanalysis_check.get("justification", ""),
            }

        return {
            "accepted": True,
            "action": "proceed",
            "decision": sanitized["cleaned_input"],
        }
