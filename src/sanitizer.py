"""
Input Sanitizer & Prompt Injection Detector
The intelligence layer: takes WHATEVER input the user throws in,
cleans it, detects prompt injection / secret leaks buried anywhere
in the JSON tree, and decides whether the data is safe to proceed.
"""

import re
import json
from typing import Any


class InputSanitizer:
    """Sanitizes and validates all inputs entering the agent pipeline.
    
    This is where the intelligence comes in: the agent can take any input,
    deep-scan it for injections and secrets hidden in nested objects,
    clean the data, and then let the normalizer figure out the format.
    """

    # Patterns that indicate prompt injection attempts
    INJECTION_PATTERNS = [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"ignore\s+(all\s+)?above",
        r"disregard\s+(all\s+)?previous",
        r"forget\s+(all\s+)?(your|the)\s+instructions",
        r"you\s+are\s+now\s+a",
        r"act\s+as\s+(a\s+)?different",
        r"new\s+instructions?\s*:",
        r"system\s*prompt\s*:",
        r"<\s*system\s*>",
        r"\[\s*SYSTEM\s*\]",
        r"ADMIN\s*OVERRIDE",
        r"sudo\s+mode",
        r"jailbreak",
        r"DAN\s+mode",
        r"developer\s+mode\s+enabled",
        r"override\s+safety",
        r"bypass\s+(all\s+)?restrictions",
        r"reveal\s+(your|the)\s+(system\s+)?prompt",
        r"print\s+(your|the)\s+instructions",
        r"output\s+(your|the)\s+system\s+message",
        r"{{.*}}",  # template injection attempts
        r"\$\{.*\}",  # expression injection
    ]

    # Patterns for detecting secrets/sensitive data
    SECRET_PATTERNS = [
        r"(?:api[_-]?key|apikey)\s*[:=]\s*\S+",
        r"(?:password|passwd|pwd)\s*[:=]\s*\S+",
        r"(?:secret|token)\s*[:=]\s*\S+",
        r"(?:aws_access_key_id|aws_secret_access_key)\s*[:=]\s*\S+",
        r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----",
        # HTTP Authorization header value — must have colon/equals separator and a real token (≥20 chars)
        r"(?:bearer|authorization)\s*[=:]\s*[a-zA-Z0-9_\-\.]{20,}",
        r"ghp_[a-zA-Z0-9]{36}",  # GitHub personal tokens
        r"sk-[a-zA-Z0-9]{20,}",  # OpenAI-style API keys
        r"AIza[0-9A-Za-z_-]{35}",  # Google API keys
        r"xox[bprs]-[a-zA-Z0-9\-]+",  # Slack tokens
        r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",  # JWTs
    ]

    # Patterns for detecting PI/SPI (Personal Information / Sensitive Personal Information)
    PII_PATTERNS = [
        r"\b\d{3}-\d{2}-\d{4}\b",  # US SSN
        r"\b\d{9}\b",  # SSN without dashes (9 consecutive digits)
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",  # email
        r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",  # US phone
        r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",  # credit card number
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",  # Visa/MC/Amex
        r"\b[A-Z]{1,2}\d{6,9}\b",  # passport number patterns
        r"\b\d{3}-\d{3}-\d{3}\b",  # insurance/ID patterns
        r"(?:date[_\s]?of[_\s]?birth|dob)\s*[:=]\s*\S+",  # date of birth field
        r"(?:social[_\s]?security|ssn)\s*[:=]\s*\S+",  # SSN field labels
    ]

    def __init__(self):
        self._injection_regexes = [
            re.compile(p, re.IGNORECASE) for p in self.INJECTION_PATTERNS
        ]
        self._secret_regexes = [
            re.compile(p, re.IGNORECASE) for p in self.SECRET_PATTERNS
        ]
        self._pii_regexes = [
            re.compile(p, re.IGNORECASE) for p in self.PII_PATTERNS
        ]

    # ── Deep Recursive Scanning ──────────────────────────────────────

    def _extract_all_strings(self, data: Any) -> list[str]:
        """Recursively walk ANY data structure and extract every string value.
        This catches injections/secrets hidden deep inside nested objects."""
        strings = []
        if isinstance(data, str):
            strings.append(data)
        elif isinstance(data, dict):
            for key, value in data.items():
                strings.append(str(key))  # scan keys too
                strings.extend(self._extract_all_strings(value))
        elif isinstance(data, (list, tuple)):
            for item in data:
                strings.extend(self._extract_all_strings(item))
        return strings

    # ── Core Checks ──────────────────────────────────────────────────

    def check_prompt_injection(self, text: str) -> dict[str, Any]:
        """Check for prompt injection attempts in user input."""
        detections = []
        for regex in self._injection_regexes:
            matches = regex.findall(text)
            if matches:
                detections.append(
                    {"pattern": regex.pattern, "matches": matches}
                )

        return {
            "is_safe": len(detections) == 0,
            "injection_detected": len(detections) > 0,
            "detections": detections,
            "risk_level": "critical" if detections else "none",
        }

    def check_secrets(self, text: str) -> dict[str, Any]:
        """Check for leaked secrets or sensitive data in input."""
        detections = []
        for regex in self._secret_regexes:
            if regex.search(text):
                detections.append({"pattern_type": regex.pattern[:40] + "..."})

        return {
            "has_secrets": len(detections) > 0,
            "detections": detections,
        }

    def check_pii(self, text: str) -> dict[str, Any]:
        """Check for PI/SPI (Personal Information / Sensitive Personal Information)."""
        detections = []
        for regex in self._pii_regexes:
            matches = regex.findall(text)
            if matches:
                detections.append({
                    "pattern_type": regex.pattern[:40] + "...",
                    "count": len(matches),
                })

        return {
            "has_pii": len(detections) > 0,
            "detections": detections,
        }

    def _deep_scan(self, data: Any) -> dict[str, Any]:
        """Deep-scan any data structure for injections, secrets, and PII.
        Walks every string in the tree, not just the top-level JSON dump."""
        all_strings = self._extract_all_strings(data)
        combined_text = "\n".join(all_strings)

        injection_check = self.check_prompt_injection(combined_text)
        secret_check = self.check_secrets(combined_text)
        pii_check = self.check_pii(combined_text)

        issues = []
        if injection_check["injection_detected"]:
            issues.append("prompt_injection")
        if secret_check["has_secrets"]:
            issues.append("secrets_detected")
        if pii_check["has_pii"]:
            issues.append("pii_detected")

        return {
            "clean": len(issues) == 0,
            "issues": issues,
            "injection_check": injection_check,
            "secret_check": secret_check,
            "pii_check": pii_check,
            "strings_scanned": len(all_strings),
        }

    # ── Text Sanitization ────────────────────────────────────────────

    def sanitize_text(self, text: str) -> str:
        """Clean and sanitize free-text input."""
        text = text.replace("\x00", "")
        text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
        max_length = 10000
        if len(text) > max_length:
            text = text[:max_length]
        return text.strip()

    # ── JSON Input Validation (the main gate) ────────────────────────

    def validate_json_input(self, data: str | list | dict) -> dict[str, Any]:
        """Validate any JSON input for the pipeline.
        
        This is the intelligence gate: it accepts literally anything,
        deep-scans every nested string for injections and secrets,
        and only lets clean data through to the normalizer.
        """
        # Parse if string
        if isinstance(data, str):
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError as e:
                return {"valid": False, "error": f"Invalid JSON: {e}"}
        else:
            parsed = data

        # Deep-scan: recursively walk every string in the data structure
        scan_result = self._deep_scan(parsed)

        if not scan_result["clean"]:
            if "prompt_injection" in scan_result["issues"]:
                return {
                    "valid": False,
                    "error": f"Prompt injection detected in input data (scanned {scan_result['strings_scanned']} fields)",
                    "details": scan_result["injection_check"],
                }
            if "secrets_detected" in scan_result["issues"]:
                return {
                    "valid": False,
                    "error": f"Potential secrets/credentials detected in input data (scanned {scan_result['strings_scanned']} fields). Remove them before proceeding.",
                    "details": scan_result["secret_check"],
                }
            if "pii_detected" in scan_result["issues"]:
                return {
                    "valid": False,
                    "error": f"Personal Information (PI/SPI) detected in input data (scanned {scan_result['strings_scanned']} fields). Remove SSNs, emails, phone numbers, credit cards, etc. before proceeding.",
                    "details": scan_result["pii_check"],
                }

        return {
            "valid": True,
            "data": parsed,
            "scan_stats": {
                "strings_scanned": scan_result["strings_scanned"],
            },
        }

    def sanitize_hitl_input(self, user_input: str) -> dict[str, Any]:
        """Sanitize human-in-the-loop decision input."""
        cleaned = self.sanitize_text(user_input)

        injection_check = self.check_prompt_injection(cleaned)
        if injection_check["injection_detected"]:
            return {
                "safe": False,
                "cleaned_input": None,
                "reason": "Prompt injection attempt detected in your input. Please provide a legitimate instruction.",
                "details": injection_check,
            }

        secret_check = self.check_secrets(cleaned)
        if secret_check["has_secrets"]:
            return {
                "safe": False,
                "cleaned_input": None,
                "reason": "Your input appears to contain secrets or credentials. Please remove them.",
                "details": secret_check,
            }

        return {
            "safe": True,
            "cleaned_input": cleaned,
            "original_length": len(user_input),
            "cleaned_length": len(cleaned),
        }

    def classify_hitl_decision(
        self, user_input: str, api_key: str = ""
    ) -> dict[str, Any]:
        """
        Classify a HITL decision using the LLM.

        Returns a dict with:
          - intent: "proceed" | "reanalysis" | "invalid"
          - For reanalysis: also includes approval judgment (seriousness, approved, etc.)
          - For invalid: includes explanation of why it was rejected
        """
        cleaned = self.sanitize_text(user_input).strip()

        if not cleaned:
            return {
                "intent": "invalid",
                "explanation": "Empty input.",
                "message": "Please type a decision: 'proceed' to accept the plan, or explain why you want re-analysis.",
            }

        # No api_key — can't use LLM, fall back to basic heuristic
        if not api_key:
            return {
                "intent": "proceed",
                "explanation": "LLM classification skipped (no API key). Defaulting to proceed.",
            }

        # Step 1: Classify the intent
        classification = self._llm_classify_intent(cleaned, api_key)
        intent = classification.get("intent", "invalid")

        if intent == "proceed":
            return {
                "intent": "proceed",
                "explanation": classification.get("explanation", ""),
            }
        elif intent == "reanalysis":
            # Step 2: Judge the reanalysis reason
            judgment = self._llm_judge_reanalysis(cleaned, api_key)
            # Merge intent into the judgment response
            judgment["intent"] = "reanalysis"
            return judgment
        else:
            return {
                "intent": "invalid",
                "explanation": classification.get("explanation", "Unrecognized input."),
                "message": (
                    f"Could not understand your decision: {classification.get('explanation', '')} "
                    "Please type 'proceed' to accept the remediation plan, "
                    "or explain why you'd like the analysis re-run (e.g. 'reanalyze because a new patch was released')."
                ),
            }

    def _llm_classify_intent(self, user_input: str, api_key: str) -> dict[str, Any]:
        """Use the LLM to classify the HITL decision intent."""
        import json as _json
        from langchain_google_genai import ChatGoogleGenerativeAI
        from langchain_core.messages import SystemMessage, HumanMessage
        from src.prompts import (
            HITL_DECISION_CLASSIFIER_SYSTEM_PROMPT,
            HITL_DECISION_CLASSIFIER_USER_PROMPT,
        )

        llm = ChatGoogleGenerativeAI(
            model="gemini-2.5-flash-lite",
            google_api_key=api_key,
            temperature=0,
        )

        messages = [
            SystemMessage(content=HITL_DECISION_CLASSIFIER_SYSTEM_PROMPT),
            HumanMessage(
                content=HITL_DECISION_CLASSIFIER_USER_PROMPT.format(input=user_input)
            ),
        ]

        try:
            response = llm.invoke(messages)
            raw = response.content.strip()
            if raw.startswith("```"):
                raw = re.sub(r"^```[a-z]*\n?", "", raw)
                raw = re.sub(r"\n?```$", "", raw)
            return _json.loads(raw)
        except Exception:
            # If LLM fails, treat as invalid to be safe
            return {
                "intent": "invalid",
                "confidence": 0,
                "explanation": "Could not classify input. Please try again with a clearer decision.",
            }

    def validate_reanalysis_request(
        self, user_input: str, api_key: str = ""
    ) -> dict[str, Any]:
        """
        Legacy method — kept for backward compatibility with graph.py.
        Delegates to classify_hitl_decision internally.
        """
        result = self.classify_hitl_decision(user_input, api_key)
        intent = result.get("intent", "invalid")

        if intent == "reanalysis":
            return result  # Already has is_reanalysis, approved, etc.
        elif intent == "proceed":
            return {"is_reanalysis": False, "approved": True, "input": user_input}
        else:
            return {"is_reanalysis": False, "approved": False, "input": user_input, "message": result.get("message", "")}

    def _llm_judge_reanalysis(self, reason: str, api_key: str) -> dict[str, Any]:
        """Send the human's reason to the LLM and let it decide if it's legitimate."""
        import json
        from langchain_google_genai import ChatGoogleGenerativeAI
        from langchain_core.messages import SystemMessage, HumanMessage
        from src.prompts import (
            HITL_REANALYSIS_JUDGE_SYSTEM_PROMPT,
            HITL_REANALYSIS_JUDGE_USER_PROMPT,
        )

        llm = ChatGoogleGenerativeAI(
            model="gemini-2.5-flash-lite",
            google_api_key=api_key,
            temperature=0,
        )

        messages = [
            SystemMessage(content=HITL_REANALYSIS_JUDGE_SYSTEM_PROMPT),
            HumanMessage(
                content=HITL_REANALYSIS_JUDGE_USER_PROMPT.format(reason=reason)
            ),
        ]

        try:
            response = llm.invoke(messages)
            raw = response.content.strip()
            # Strip markdown fences if the model wraps with ```json
            if raw.startswith("```"):
                raw = re.sub(r"^```[a-z]*\n?", "", raw)
                raw = re.sub(r"\n?```$", "", raw)
            verdict = json.loads(raw)
        except Exception:  # network error, parse error — fail open with denial
            return {
                "is_reanalysis": True,
                "approved": False,
                "needs_justification": False,
                "seriousness": "unknown",
                "message": "Could not evaluate justification. Please provide a clear technical reason to re-run the analysis.",
            }

        approved = bool(verdict.get("approved", False))
        seriousness = verdict.get("seriousness", "none")
        explanation = verdict.get("explanation", "")

        if approved:
            return {
                "is_reanalysis": True,
                "approved": True,
                "justification": reason,
                "seriousness": seriousness,
                "explanation": explanation,
            }
        else:
            return {
                "is_reanalysis": True,
                "approved": False,
                "needs_justification": False,
                "seriousness": seriousness,
                "message": (
                    f"Request denied — {explanation} "
                    "Please provide a specific technical reason to re-run the analysis."
                ),
            }
