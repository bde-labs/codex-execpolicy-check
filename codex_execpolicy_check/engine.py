from __future__ import annotations
import unicodedata
from typing import Optional
from .model import CommandEvaluation, Decision, Finding, Policy, PrefixRule, RuleMatch
from .paths import executable_lookup_key, executable_path_lookup_key, is_absolute_executable_path

def canonical_key(raw: str) -> str:
    return unicodedata.normalize('NFD', unicodedata.normalize('NFD', raw).casefold())

def _matches(rule: PrefixRule, cmd: list[str]) -> bool:
    if len(cmd) < len(rule.pattern):
        return False
    key = canonical_key if rule.canonical_matching else lambda x: x
    return all(any(key(token) == key(alt) for alt in part.alternatives) for part, token in zip(rule.pattern, cmd))

def matches_for_command(policy: Policy, cmd: list[str], resolve_host_executables: bool = False, windows: bool = False) -> list[RuleMatch]:
    if not cmd:
        return []
    def collect(argv: list[str], resolved: Optional[str] = None) -> list[RuleMatch]:
        result = []
        exact = [rule for rule in policy.rules if rule.program == argv[0]]
        canonical = [rule for rule in policy.rules if rule.program != argv[0] and rule.canonical_matching and canonical_key(rule.program) == canonical_key(argv[0])]
        for rule in exact + canonical:
            if resolved and rule.program != argv[0]:
                paths = policy.host_executables_by_name.get(executable_lookup_key(rule.program, windows))
                if paths is not None and resolved not in paths:
                    continue
            if _matches(rule, argv):
                result.append(RuleMatch(rule, tuple(argv[:len(rule.pattern)]), resolved))
        return result
    result = collect(cmd)
    if result or not resolve_host_executables or not is_absolute_executable_path(cmd[0], windows):
        return result
    name = executable_path_lookup_key(cmd[0], windows)
    paths = policy.host_executables_by_name.get(name)
    if paths is not None and cmd[0] not in paths:
        return []
    return collect([name] + cmd[1:], cmd[0])

def evaluate_command(policy: Policy, cmd: list[str], resolve_host_executables: bool = False, windows: bool = False) -> CommandEvaluation:
    matches = matches_for_command(policy, cmd, resolve_host_executables, windows)
    order = {Decision.ALLOW: 0, Decision.PROMPT: 1, Decision.FORBIDDEN: 2}
    return CommandEvaluation(cmd, max((m.rule.decision for m in matches), key=order.get, default=None), matches)

def merge_overlay(managed: Policy, overlay: Policy) -> Policy:
    p = Policy(managed.rules + overlay.rules, managed.network_rules + overlay.network_rules, dict(managed.host_executables_by_name), managed.findings + overlay.findings)
    p.host_executables_by_name.update(overlay.host_executables_by_name)
    return p

def compiled_network_domains(policy: Policy) -> tuple[list[str], list[str]]:
    allowed, denied = [], []
    for rule in policy.network_rules:
        if rule.decision == Decision.PROMPT:
            continue
        target, other = (allowed, denied) if rule.decision == Decision.ALLOW else (denied, allowed)
        if rule.host in other: other.remove(rule.host)
        if rule.host in target: target.remove(rule.host)
        target.append(rule.host)
    return allowed, denied

def check_network_traps(policy: Policy) -> list[Finding]:
    findings, previous = [], {}
    for r in policy.network_rules:
        if r.decision == Decision.PROMPT:
            findings.append(Finding('network-prompt-ignored', r.file, r.line, "network_rule for %r (%s) uses decision='prompt', which compiled_network_domains() silently ignores" % (r.raw_host, r.protocol)))
        else:
            old = previous.get(r.host)
            if old and old.decision != r.decision:
                findings.append(Finding('network-host-override', r.file, r.line, "network_rule for %r (normalized %r) sets %r, overriding earlier %r at %s:%d" % (r.raw_host, r.host, r.decision.value, old.decision.value, old.file, old.line)))
            previous[r.host] = r
    return findings

def _pattern_text(rule: PrefixRule) -> str:
    return ' '.join('|'.join(x.alternatives) for x in rule.pattern)

def _has_foldable_chars(raw: str) -> bool:
    return any(not c.isascii() or ('a' <= c.lower() <= 'z') for c in raw)

def _rule_covers_token(rule: PrefixRule, pos: int, token: str, folded: bool) -> bool:
    needs_fold = folded and _has_foldable_chars(token)
    if needs_fold and not rule.canonical_matching:
        return False
    part = rule.pattern[1 + pos]
    return any(canonical_key(a) == canonical_key(token) if rule.canonical_matching else a == token for a in part.alternatives)

def can_weaken_fallback(weak: PrefixRule, fallback: PrefixRule, protecting: list[PrefixRule]) -> bool:
    rank = {Decision.ALLOW: 0, Decision.PROMPT: 1, Decision.FORBIDDEN: 2}
    if rank[weak.decision] >= rank[fallback.decision]:
        return False
    weak_rest = weak.pattern[1:]
    fallback_rest = fallback.pattern[1:]
    overlap: list[list[tuple[str, bool]]] = []
    for i in range(max(len(weak_rest), len(fallback_rest))):
        if i < len(weak_rest) and i < len(fallback_rest):
            a, b = weak_rest[i], fallback_rest[i]
            if weak.canonical_matching and fallback.canonical_matching:
                b_keys = {canonical_key(y) for y in b.alternatives}
                tokens = [(x, True) for x in a.alternatives if canonical_key(x) in b_keys]
            elif weak.canonical_matching:
                a_keys = {canonical_key(x) for x in a.alternatives}
                tokens = [(y, False) for y in b.alternatives if canonical_key(y) in a_keys]
            elif fallback.canonical_matching:
                b_keys = {canonical_key(y) for y in b.alternatives}
                tokens = [(x, False) for x in a.alternatives if canonical_key(x) in b_keys]
            else:
                b_exact = set(b.alternatives)
                tokens = [(x, False) for x in a.alternatives if x in b_exact]
            if not tokens:
                return False
            overlap.append(tokens)
        elif i < len(weak_rest):
            overlap.append([(x, weak.canonical_matching) for x in weak_rest[i].alternatives])
        else:
            overlap.append([(y, fallback.canonical_matching) for y in fallback_rest[i].alternatives])
    valid_prot = [
        rule for rule in protecting
        if rank[rule.decision] >= rank[fallback.decision] and len(rule.pattern) <= 1 + len(overlap)
    ]
    if not valid_prot:
        return True
    frontier: set[tuple[int, ...]] = {tuple(range(len(valid_prot)))}
    for pos, tokens in enumerate(overlap):
        next_frontier: set[tuple[int, ...]] = set()
        for active in frontier:
            if any(len(valid_prot[idx].pattern) - 1 <= pos for idx in active):
                continue
            for token, folded in tokens:
                nxt = tuple(idx for idx in active if _rule_covers_token(valid_prot[idx], pos, token, folded))
                if not nxt:
                    return True
                if not any(len(valid_prot[idx].pattern) - 1 <= pos + 1 for idx in nxt):
                    next_frontier.add(nxt)
        if not next_frontier:
            return False
        frontier = next_frontier
    return False

def audit_managed_requirements(candidate: Policy, managed: Policy, windows: bool = False) -> list[Finding]:
    findings = []
    if candidate.host_executables_by_name != managed.host_executables_by_name:
        names = sorted(k for k in set(candidate.host_executables_by_name) | set(managed.host_executables_by_name) if candidate.host_executables_by_name.get(k) != managed.host_executables_by_name.get(k))
        findings.append(Finding('managed-host-executable-drift', '', 0, 'host_executable declarations drift from managed requirements for: ' + ', '.join(names)))
    for r in managed.rules:
        if not any((r.pattern, r.decision, r.justification, r.canonical_matching) == (c.pattern, c.decision, c.justification, c.canonical_matching) for c in candidate.rules_by_program.get(r.program, [])):
            findings.append(Finding('managed-prefix-rule-missing', '', 0, "managed prefix_rule %r (decision=%r) is missing from effective policy" % (_pattern_text(r), r.decision.value)))
    def protecting_for(target_program: str, weak_rule: PrefixRule, require_canonical: bool) -> list[PrefixRule]:
        target_key = canonical_key(target_program)
        if require_canonical:
            return [r for r in candidate.rules if r != weak_rule and r.canonical_matching and canonical_key(r.program) == target_key]
        return [r for r in candidate.rules if r != weak_rule and (r.program == target_program or (r.canonical_matching and canonical_key(r.program) == target_key))]
    for program, rules in candidate.rules_by_program.items():
        if not is_absolute_executable_path(program, windows): continue
        base = executable_path_lookup_key(program, windows)
        base_paths = managed.host_executables_by_name.get(base)
        for weak in rules:
            for fallback in managed.rules:
                if is_absolute_executable_path(fallback.program, windows): continue
                fb_key = executable_lookup_key(fallback.program, windows)
                if fb_key != base and not ((fallback.canonical_matching or weak.canonical_matching) and canonical_key(fallback.program) == canonical_key(base)): continue
                fb_paths = managed.host_executables_by_name.get(fb_key)
                weakens = False
                if not weak.canonical_matching:
                    if base_paths is not None and program not in base_paths: continue
                    if fb_key != base and not fallback.canonical_matching: continue
                    if fb_paths is not None and program not in fb_paths: continue
                    weakens = can_weaken_fallback(weak, fallback, protecting_for(program, weak, False))
                elif fb_paths is not None:
                    prog_key = canonical_key(program)
                    for path in fb_paths:
                        if canonical_key(path) != prog_key: continue
                        path_base = executable_path_lookup_key(path, windows)
                        path_allowed = managed.host_executables_by_name.get(path_base)
                        if path_allowed is not None and path not in path_allowed: continue
                        if can_weaken_fallback(weak, fallback, protecting_for(path, weak, False)):
                            weakens = True
                            break
                else:
                    sep = max(program.rfind('/'), program.rfind('\\')) if windows else program.rfind('/')
                    dir_part = program[:sep + 1]
                    prog_needs_fold = _has_foldable_chars(program) if (fallback.canonical_matching or windows) else _has_foldable_chars(dir_part)
                    target = program if prog_needs_fold else (dir_part + fallback.program)
                    weakens = can_weaken_fallback(weak, fallback, protecting_for(target, weak, prog_needs_fold))
                if weakens:
                    findings.append(Finding('managed-fallback-weakened', '', 0, "exact-path rule %r (decision=%r) weakens managed basename rule %r (decision=%r)" % (_pattern_text(weak), weak.decision.value, _pattern_text(fallback), fallback.decision.value)))
    for host in compiled_network_domains(managed)[1]:
        if host not in compiled_network_domains(candidate)[1]:
            findings.append(Finding('managed-network-denial-overridden', '', 0, "managed network denial for %r is not preserved in effective policy" % host))
    return list(dict.fromkeys(findings))
