from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

class Decision(str, Enum):
    ALLOW = 'allow'
    PROMPT = 'prompt'
    FORBIDDEN = 'forbidden'

@dataclass(frozen=True)
class PatternToken:
    alternatives: tuple[str, ...]

PrefixPattern = tuple[PatternToken, ...]

@dataclass(frozen=True)
class PrefixRule:
    pattern: PrefixPattern
    decision: Decision
    justification: Optional[str] = None
    canonical_matching: bool = False
    @property
    def program(self) -> str:
        return self.pattern[0].alternatives[0]

@dataclass(frozen=True)
class NetworkRule:
    host: str
    raw_host: str
    protocol: str
    decision: Decision
    file: str
    line: int

@dataclass(frozen=True)
class Finding:
    check_id: str
    file: str
    line: int
    message: str

@dataclass(frozen=True)
class RuleMatch:
    rule: PrefixRule
    matched_prefix: tuple[str, ...]
    resolved_program: Optional[str] = None

@dataclass(frozen=True)
class CommandEvaluation:
    argv: list[str]
    decision: Optional[Decision]
    matches: list[RuleMatch]

@dataclass
class Policy:
    rules: list[PrefixRule] = field(default_factory=list)
    network_rules: list[NetworkRule] = field(default_factory=list)
    host_executables_by_name: dict[str, tuple[str, ...]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    @property
    def rules_by_program(self) -> dict[str, list[PrefixRule]]:
        result = {}
        for rule in self.rules:
            result.setdefault(rule.program, []).append(rule)
        return result
