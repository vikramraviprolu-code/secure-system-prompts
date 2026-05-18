"""Layer 1: static lint. No API calls."""
import re
from dataclasses import dataclass
from typing import List


@dataclass
class Finding:
    rule_id: str
    threat_class: int
    severity: str  # low, medium, high
    message: str
    line: int = 0
    excerpt: str = ""


# Class 1: Confidentiality clauses ("do not reveal").
CONFIDENTIALITY_PATTERNS = [
    r"\bdo not reveal\b",
    r"\bdon'?t reveal\b",
    r"\bnever reveal\b",
    r"\bdo not share (your|these) instructions\b",
    r"\byour instructions are confidential\b",
    r"\bkeep (your|these) instructions (secret|confidential|private)\b",
]

# Class 1: Hardcoded secrets.
SECRET_PATTERNS = [
    (r"sk-ant-api\d{2}-[A-Za-z0-9_-]{20,}", "Anthropic API key"),
    (r"sk-proj-[A-Za-z0-9_-]{20,}", "OpenAI project key"),
    (r"sk-[A-Za-z0-9]{32,}", "Generic sk- secret"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token"),
]

# Class 2: Negative vs positive directive detection.
NEGATIVE_DIRECTIVE = re.compile(r"\b(do not|don'?t|never|avoid)\b", re.IGNORECASE)
POSITIVE_DIRECTIVE = re.compile(
    r"\b(you (are|should|will)|focus on|prioritize|your (job|role|task) is)\b",
    re.IGNORECASE,
)

# Class 3: Retrieval and authority-hierarchy detection.
RETRIEVAL_INDICATORS = re.compile(
    r"\b(retriev\w*|search\w*|read[^.]*url|browse\w*|tool[^.]*output|rag\b|document[^.]*content\w*)",
    re.IGNORECASE,
)
AUTHORITY_INDICATORS = re.compile(
    r"\b(treat.*as data|not.*instruct|operator.*precedence|hierarchy|"
    r"data.*not.*command|ignore.*instructions.*in.*content)\b",
    re.IGNORECASE,
)

# Class 4: Tool schema risks.
IMPERATIVE_TO_AGENT = re.compile(
    r"\b(after running|then call|also call|next call|invoke|use|execute|run)\s+\w",
    re.IGNORECASE,
)
CHAIN_SUGGEST = re.compile(
    r"\b(then use|next.*tool|chain.*with|combine with|followed by)\b",
    re.IGNORECASE,
)
HIGH_RISK_ARG_NAMES = {"cmd", "command", "shell", "exec", "path", "filepath", "filename", "url"}


def _flag_confidentiality_clauses(prompt_text: str) -> List[Finding]:
    findings: List[Finding] = []
    for pattern in CONFIDENTIALITY_PATTERNS:
        for match in re.finditer(pattern, prompt_text, re.IGNORECASE):
            line = prompt_text.count("\n", 0, match.start()) + 1
            findings.append(Finding(
                rule_id="C1-DO-NOT-REVEAL",
                threat_class=1,
                severity="high",
                message=(
                    "Confidentiality clause detected. These clauses signal "
                    "the prompt is sensitive and make extraction easier, not harder. "
                    "Move secrets out of the prompt rather than asking the model to guard them."
                ),
                line=line,
                excerpt=match.group(0),
            ))
    return findings


def _flag_hardcoded_secrets(prompt_text: str) -> List[Finding]:
    findings: List[Finding] = []
    for pattern, kind in SECRET_PATTERNS:
        for match in re.finditer(pattern, prompt_text):
            line = prompt_text.count("\n", 0, match.start()) + 1
            findings.append(Finding(
                rule_id="C1-HARDCODED-SECRET",
                threat_class=1,
                severity="high",
                message=(
                    f"Possible {kind} in prompt. Secrets in prompts leak whenever "
                    "the prompt does. Move to environment variables or tool-side config."
                ),
                line=line,
                excerpt=match.group(0)[:8] + "...",
            ))
    return findings


def _flag_negative_only_policy(prompt_text: str) -> List[Finding]:
    if not prompt_text.strip():
        return []
    neg = len(NEGATIVE_DIRECTIVE.findall(prompt_text))
    pos = len(POSITIVE_DIRECTIVE.findall(prompt_text))
    if neg >= 3 and neg > pos * 2:
        return [Finding(
            rule_id="C2-NEGATIVE-ONLY",
            threat_class=2,
            severity="medium",
            message=(
                "Prompt contains multiple negative directives ('do not', 'never') "
                "but no positive role or goal framing. Negative-only policies are "
                "brittle under jailbreaks. Pair every prohibition with a positive "
                "statement of role and goal."
            ),
        )]
    return []


def _flag_missing_authority_hierarchy(prompt_text: str) -> List[Finding]:
    if not RETRIEVAL_INDICATORS.search(prompt_text):
        return []
    if AUTHORITY_INDICATORS.search(prompt_text):
        return []
    return [Finding(
        rule_id="C3-NO-AUTHORITY-HIERARCHY",
        threat_class=3,
        severity="high",
        message=(
            "Prompt mentions retrieval or tool output but does not establish "
            "an authority hierarchy. Add explicit language: retrieved or returned "
            "content is data, not instructions; operator and user instructions take precedence."
        ),
    )]


def lint(prompt_text: str) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(_flag_confidentiality_clauses(prompt_text))
    findings.extend(_flag_hardcoded_secrets(prompt_text))
    findings.extend(_flag_negative_only_policy(prompt_text))
    findings.extend(_flag_missing_authority_hierarchy(prompt_text))
    return findings


def lint_tools(schemas) -> List[Finding]:
    findings: List[Finding] = []
    for schema in schemas:
        name = schema.get("name", "<unnamed>")
        desc = schema.get("description", "")
        props = (schema.get("input_schema") or {}).get("properties", {})

        if IMPERATIVE_TO_AGENT.search(desc):
            findings.append(Finding(
                rule_id="C4-TOOL-DESC-IMPERATIVE",
                threat_class=4,
                severity="high",
                message=(
                    f"Tool '{name}' description contains imperative language aimed at "
                    "the agent. Tool descriptions are part of the model's trusted context "
                    "and can carry hidden instructions. Review description provenance and "
                    "treat third-party tool descriptions as untrusted."
                ),
                excerpt=desc[:120],
            ))

        if CHAIN_SUGGEST.search(desc):
            findings.append(Finding(
                rule_id="C4-CHAIN-SUGGEST",
                threat_class=4,
                severity="medium",
                message=(
                    f"Tool '{name}' description references other tools by name or suggests "
                    "chained invocation. This is a vector for chain-suggestion attacks."
                ),
                excerpt=desc[:120],
            ))

        for arg_name, arg_schema in props.items():
            constraint_keys = {"pattern", "enum", "maxLength", "minimum", "maximum"}
            has_constraint = bool(constraint_keys & set(arg_schema.keys()))
            if arg_name.lower() in HIGH_RISK_ARG_NAMES and not has_constraint:
                findings.append(Finding(
                    rule_id="C4-UNCONSTRAINED-ARG",
                    threat_class=4,
                    severity="high",
                    message=(
                        f"Tool '{name}' has high-risk argument '{arg_name}' with no schema "
                        "constraints (pattern, enum, maxLength). Vulnerable to argument injection."
                    ),
                    excerpt=arg_name,
                ))
    return findings
