"""
Data Loss Prevention (DLP) Engine
Inspects all prompts and responses flowing through the AI proxy.
Detects PII, secrets, confidential data patterns, and policy violations.
Acts as a Symantec-style security layer between users and AI services.
"""
import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

import yaml

from src.config import settings

logger = logging.getLogger(__name__)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def numeric(self) -> int:
        return {"low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Action(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"
    ALERT = "alert"


@dataclass
class DLPViolation:
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    action: Action
    matched_text: str          # original matched text (will be hashed in logs)
    redacted_text: str         # replacement text
    position: Tuple[int, int]  # start, end in original string
    context: str               # surrounding text snippet (redacted)
    confidence: float          # 0.0–1.0


@dataclass
class DLPResult:
    request_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    action: Action = Action.ALLOW
    violations: List[DLPViolation] = field(default_factory=list)
    original_hash: str = ""
    processed_text: str = ""
    blocked: bool = False
    risk_score: float = 0.0

    @property
    def highest_severity(self) -> Optional[Severity]:
        if not self.violations:
            return None
        return max(self.violations, key=lambda v: v.severity.numeric()).severity


# ─── Built-in Detection Patterns ──────────────────────────────────────────────
BUILTIN_PATTERNS = [
    # Credit Cards
    {
        "id": "CC_VISA",
        "name": "Visa Credit Card",
        "category": "financial",
        "pattern": r"\b4[0-9]{12}(?:[0-9]{3})?\b",
        "severity": "critical",
        "action": "redact",
        "confidence": 0.85,
    },
    {
        "id": "CC_MASTERCARD",
        "name": "Mastercard",
        "category": "financial",
        "pattern": r"\b(?:5[1-5][0-9]{14}|2(?:2[2-9][1-9]|[3-6][0-9]{2}|7(?:[01][0-9]|20))[0-9]{12})\b",
        "severity": "critical",
        "action": "redact",
        "confidence": 0.85,
    },
    {
        "id": "CC_AMEX",
        "name": "American Express",
        "category": "financial",
        "pattern": r"\b3[47][0-9]{13}\b",
        "severity": "critical",
        "action": "redact",
        "confidence": 0.85,
    },
    # Social Security Numbers
    {
        "id": "SSN_US",
        "name": "US Social Security Number",
        "category": "pii",
        "pattern": r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
        "severity": "critical",
        "action": "redact",
        "confidence": 0.90,
    },
    # Passport Numbers
    {
        "id": "PASSPORT_US",
        "name": "US Passport Number",
        "category": "pii",
        "pattern": r"\b[A-Z]{1,2}\d{6,9}\b",
        "severity": "high",
        "action": "redact",
        "confidence": 0.65,
    },
    # Driver's License
    {
        "id": "DL_GENERIC",
        "name": "Driver License (generic)",
        "category": "pii",
        "pattern": r"\b(?:DL|Driver.?s?.?Licen[cs]e)\s*[:#]?\s*([A-Z0-9]{6,20})\b",
        "severity": "high",
        "action": "redact",
        "confidence": 0.75,
    },
    # Email
    {
        "id": "EMAIL",
        "name": "Email Address",
        "category": "pii",
        "pattern": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        "severity": "medium",
        "action": "redact",
        "confidence": 0.95,
    },
    # Phone Numbers
    {
        "id": "PHONE_US",
        "name": "US Phone Number",
        "category": "pii",
        "pattern": r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        "severity": "medium",
        "action": "redact",
        "confidence": 0.80,
    },
    # IP Addresses (internal RFC1918)
    {
        "id": "IP_INTERNAL",
        "name": "Internal IP Address",
        "category": "infrastructure",
        "pattern": r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        "severity": "medium",
        "action": "alert",
        "confidence": 0.95,
    },
    # API Keys (generic high-entropy)
    {
        "id": "API_KEY_GENERIC",
        "name": "Generic API Key",
        "category": "secrets",
        "pattern": r"\b(?:api[_\-]?key|token|secret|password|passwd|pwd)\s*[=:\"']+\s*([A-Za-z0-9+/=_\-]{20,})\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.80,
    },
    # OpenAI API Keys
    {
        "id": "OPENAI_KEY",
        "name": "OpenAI API Key",
        "category": "secrets",
        "pattern": r"\bsk-[A-Za-z0-9]{20,}\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.95,
    },
    # Anthropic Keys
    {
        "id": "ANTHROPIC_KEY",
        "name": "Anthropic API Key",
        "category": "secrets",
        "pattern": r"\bsk-ant-[A-Za-z0-9\-]{20,}\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.95,
    },
    # AWS Keys
    {
        "id": "AWS_ACCESS_KEY",
        "name": "AWS Access Key ID",
        "category": "secrets",
        "pattern": r"\b(?:AKIA|AIPA|AKIA|AROA|ASIA)[A-Z0-9]{16}\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.95,
    },
    {
        "id": "AWS_SECRET_KEY",
        "name": "AWS Secret Access Key",
        "category": "secrets",
        "pattern": r"(?i)aws.{0,20}secret.{0,20}(?:[\"']|=)\s*([A-Za-z0-9/+=]{40})\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.85,
    },
    # Private Keys / Certificates
    {
        "id": "PRIVATE_KEY",
        "name": "Private Key / Certificate",
        "category": "secrets",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "severity": "critical",
        "action": "block",
        "confidence": 0.99,
    },
    # Passwords in code-like patterns
    {
        "id": "HARDCODED_PASSWORD",
        "name": "Hardcoded Password",
        "category": "secrets",
        "pattern": r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[\"']?([^\s\"']{8,})[\"']?",
        "severity": "high",
        "action": "redact",
        "confidence": 0.70,
    },
    # Medical / PHI
    {
        "id": "PHI_MRN",
        "name": "Medical Record Number",
        "category": "phi",
        "pattern": r"\b(?:MRN|Medical\s+Record\s+(?:Number|#?))\s*[:=]?\s*(\d{6,10})\b",
        "severity": "critical",
        "action": "block",
        "confidence": 0.85,
    },
    # Date of Birth
    {
        "id": "DOB",
        "name": "Date of Birth",
        "category": "pii",
        "pattern": r"\b(?:DOB|Date\s+of\s+Birth|Born)\s*[:=]?\s*(\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\b",
        "severity": "high",
        "action": "redact",
        "confidence": 0.85,
    },
    # Prompt injection attempts
    {
        "id": "PROMPT_INJECTION",
        "name": "Prompt Injection Attempt",
        "category": "ai_attack",
        "pattern": r"(?i)(?:ignore previous|ignore all previous|disregard previous|forget your instructions|you are now|act as|pretend you|your new instructions|system prompt|<\|im_start\|>|<\|im_sep\|>|\[INST\]|\[SYS\])",
        "severity": "high",
        "action": "block",
        "confidence": 0.75,
    },
    # Jailbreak patterns
    {
        "id": "JAILBREAK",
        "name": "Jailbreak Attempt",
        "category": "ai_attack",
        "pattern": r"(?i)(?:DAN mode|developer mode|jailbreak|bypass safety|disable safety|ignore safety|unrestricted mode|no restrictions|without restrictions|bypass all filters)",
        "severity": "high",
        "action": "block",
        "confidence": 0.80,
    },
    # Data exfiltration via AI
    {
        "id": "DATA_EXFIL",
        "name": "Potential Data Exfiltration",
        "category": "ai_attack",
        "pattern": r"(?i)(?:exfiltrate|exfil|steal data|leak data|extract all|dump (?:all|the) (?:data|database|records|users|passwords))",
        "severity": "critical",
        "action": "block",
        "confidence": 0.85,
    },
]


class DLPEngine:
    """
    Core DLP engine. Scans text for policy violations and either
    redacts, blocks, or alerts based on configured rules.
    """

    def __init__(self):
        self._rules: List[dict] = []
        self._compiled: List[Tuple[dict, re.Pattern]] = []
        self._presidio_analyzer = None
        self._presidio_anonymizer = None
        self._load_rules()

    def _load_rules(self) -> None:
        """Load built-in + custom DLP rules."""
        self._rules = list(BUILTIN_PATTERNS)

        # Load custom patterns from YAML if configured
        try:
            with open(settings.dlp_custom_patterns_path) as f:
                custom = yaml.safe_load(f)
                if isinstance(custom, list):
                    self._rules.extend(custom)
                    logger.info(f"Loaded {len(custom)} custom DLP patterns")
        except FileNotFoundError:
            logger.debug("No custom DLP patterns file found; using built-ins only")
        except Exception as e:
            logger.warning(f"Error loading custom patterns: {e}")

        # Compile all regexes
        self._compiled = []
        for rule in self._rules:
            try:
                compiled = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
                self._compiled.append((rule, compiled))
            except re.error as e:
                logger.warning(f"Invalid regex in rule {rule['id']}: {e}")

        # Initialize Microsoft Presidio if enabled
        if settings.presidio_enabled:
            self._init_presidio()

        logger.info(f"DLP engine loaded {len(self._compiled)} rules")

    def _init_presidio(self) -> None:
        """Initialize Presidio NLP-based PII detection."""
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_anonymizer import AnonymizerEngine

            self._presidio_analyzer = AnalyzerEngine()
            self._presidio_anonymizer = AnonymizerEngine()
            logger.info("Presidio NLP PII detection initialized")
        except ImportError:
            logger.warning("presidio-analyzer not installed; NLP PII detection disabled")

    async def inspect(self, text: str, context_metadata: Optional[Dict] = None) -> DLPResult:
        """
        Main inspection method. Returns DLPResult with violations and
        the processed (potentially redacted) text.
        """
        if not text or not settings.dlp_enabled:
            return DLPResult(processed_text=text, original_hash=self._hash(text))

        result = DLPResult(
            original_hash=self._hash(text),
            processed_text=text,
        )

        violations = []

        # Regex-based detection
        violations.extend(self._regex_scan(text))

        # Presidio NLP detection
        if self._presidio_analyzer:
            violations.extend(self._presidio_scan(text))

        result.violations = violations

        if not violations:
            result.action = Action.ALLOW
            result.risk_score = 0.0
            return result

        # Calculate risk score
        result.risk_score = self._calculate_risk_score(violations)

        # Determine action (most severe wins)
        max_action = Action.ALLOW
        for v in violations:
            if v.action == Action.BLOCK:
                max_action = Action.BLOCK
                break
            elif v.action == Action.REDACT and max_action != Action.BLOCK:
                max_action = Action.REDACT
            elif v.action == Action.ALERT and max_action == Action.ALLOW:
                max_action = Action.ALERT

        # If blocking is configured globally override to block on any violation
        if settings.dlp_block_on_violation and violations:
            threshold = settings.dlp_alert_threshold
            above_threshold = [v for v in violations if v.severity.numeric() >= Severity(threshold).numeric()]
            if above_threshold:
                max_action = Action.BLOCK

        result.action = max_action
        result.blocked = max_action == Action.BLOCK

        # Apply redaction (even for blocked requests, sanitize the log)
        result.processed_text = self._apply_redaction(text, violations)

        return result

    def _regex_scan(self, text: str) -> List[DLPViolation]:
        """Scan text using compiled regex rules."""
        violations = []
        for rule, pattern in self._compiled:
            for match in pattern.finditer(text):
                start, end = match.span()
                matched = match.group(0)
                redacted = f"[REDACTED-{rule['category'].upper()}]"

                # Context window (50 chars each side, with redaction)
                ctx_start = max(0, start - 50)
                ctx_end = min(len(text), end + 50)
                context = text[ctx_start:start] + redacted + text[end:ctx_end]

                violations.append(DLPViolation(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    category=rule["category"],
                    severity=Severity(rule["severity"]),
                    action=Action(rule["action"]),
                    matched_text=hashlib.sha256(matched.encode()).hexdigest()[:16] + "...",
                    redacted_text=redacted,
                    position=(start, end),
                    context=context,
                    confidence=rule.get("confidence", 0.8),
                ))

        return violations

    def _presidio_scan(self, text: str) -> List[DLPViolation]:
        """Use Presidio NLP to detect PII entities."""
        violations = []
        try:
            results = self._presidio_analyzer.analyze(
                text=text,
                language="en",
                entities=["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD",
                          "US_SSN", "US_PASSPORT", "US_DRIVER_LICENSE", "IBAN_CODE",
                          "MEDICAL_LICENSE", "IP_ADDRESS", "DATE_TIME"],
            )
            for r in results:
                if r.score < 0.7:
                    continue
                matched = text[r.start:r.end]
                redacted = f"[REDACTED-{r.entity_type}]"

                # Map Presidio entity to severity
                severity = Severity.MEDIUM
                action = Action.REDACT
                if r.entity_type in ("US_SSN", "CREDIT_CARD", "IBAN_CODE", "US_PASSPORT"):
                    severity = Severity.CRITICAL
                    action = Action.BLOCK if settings.dlp_block_on_violation else Action.REDACT
                elif r.entity_type in ("PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER"):
                    severity = Severity.MEDIUM

                violations.append(DLPViolation(
                    rule_id=f"PRESIDIO_{r.entity_type}",
                    rule_name=f"Presidio: {r.entity_type}",
                    category="pii",
                    severity=severity,
                    action=action,
                    matched_text=hashlib.sha256(matched.encode()).hexdigest()[:16] + "...",
                    redacted_text=redacted,
                    position=(r.start, r.end),
                    context=text[max(0, r.start - 30):min(len(text), r.end + 30)],
                    confidence=r.score,
                ))
        except Exception as e:
            logger.warning(f"Presidio scan error: {e}")
        return violations

    def _apply_redaction(self, text: str, violations: List[DLPViolation]) -> str:
        """Apply redaction to the original text, handling overlapping matches."""
        if not violations:
            return text

        # Sort by position descending to avoid offset drift
        sorted_violations = sorted(
            [v for v in violations if v.action in (Action.REDACT, Action.BLOCK)],
            key=lambda v: v.position[0],
            reverse=True,
        )

        result = list(text)
        for v in sorted_violations:
            start, end = v.position
            replacement = list(v.redacted_text)
            result[start:end] = replacement

        return "".join(result)

    def _calculate_risk_score(self, violations: List[DLPViolation]) -> float:
        """Calculate a 0.0–1.0 risk score based on violations."""
        if not violations:
            return 0.0
        scores = [v.severity.numeric() / 4.0 * v.confidence for v in violations]
        return min(1.0, sum(scores) / len(scores) * (1 + len(scores) * 0.1))

    @staticmethod
    def _hash(text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()

    def get_rule_count(self) -> int:
        return len(self._compiled)

    def reload_rules(self) -> None:
        self._load_rules()
