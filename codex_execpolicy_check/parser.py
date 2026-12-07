from __future__ import annotations
import ast
import shlex
from typing import Optional
from .engine import matches_for_command
from .model import Decision, Finding, NetworkRule, PatternToken, Policy, PrefixRule
from .paths import ascii_lower, executable_lookup_key, extract_path_basename, is_absolute_executable_path, is_valid_bare_executable_name

class Invalid(Exception):
    def __init__(self, check: str, message: str, line: Optional[int] = None) -> None:
        self.check, self.message, self.line = check, message, line

def normalize_network_rule_host(raw: str) -> str:
    if not isinstance(raw, str): raise ValueError('host must be a string')
    host = raw.strip()
    if not host or any(x in host for x in ('://', '/', '?', '#')): raise ValueError('invalid host')
    if host.startswith('['):
        if ']' not in host: raise ValueError('invalid host')
        host, rest = host[1:].split(']', 1)
        if rest and (not rest.startswith(':') or not rest[1:] or not all('0' <= c <= '9' for c in rest[1:])): raise ValueError('invalid port')
    elif host.count(':') == 1:
        candidate, port = host.split(':')
        if candidate and port and all('0' <= c <= '9' for c in port): host = candidate
    host = ascii_lower(host.rstrip('.').strip())
    if not host or '*' in host or any(c.isspace() for c in host): raise ValueError('invalid host')
    return host

def parse_rules_files(files: list[tuple[str, str]], windows: bool = False) -> Policy:
    policy = Policy()
    pending: list[tuple[str, int, list[PrefixRule], list[tuple[str, list[str]]]]] = []
    for filename, source in files:
        env = {}
        def fail(check, msg, line): policy.findings.append(Finding(check, filename, line, msg))
        def value(node, depth=0):
            if depth > 16: raise Invalid('unsupported-starlark', 'expression exceeds maximum depth', node.lineno)
            if isinstance(node, ast.Constant) and (type(node.value) in (str, bool) or node.value is None): return node.value
            if isinstance(node, ast.List): return [value(x, depth+1) for x in node.elts]
            if isinstance(node, ast.Name):
                if node.id not in env: raise Invalid('undefined-name', 'undefined name: ' + node.id, node.lineno)
                return env[node.id]
            raise Invalid('unsupported-starlark', 'unsupported expression: ' + type(node).__name__, node.lineno)
        try: tree = ast.parse(source, filename=filename, mode='exec')
        except SyntaxError as exc:
            fail('rules-syntax-error', exc.msg, exc.lineno or 1)
            continue
        except ValueError as exc:
            if '\x00' not in source:
                raise
            fail('rules-syntax-error', str(exc), 1)
            continue
        for stmt in tree.body:
            try:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id not in ('prefix_rule', 'network_rule', 'host_executable'):
                    env[stmt.targets[0].id] = value(stmt.value)
                    continue
                if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call) or not isinstance(stmt.value.func, ast.Name) or stmt.value.func.id not in ('prefix_rule', 'network_rule', 'host_executable'):
                    raise Invalid('unsupported-starlark', 'unsupported statement: ' + type(stmt).__name__)
                call = stmt.value
                name = call.func.id
                fields = {'prefix_rule': ['pattern', 'decision', 'match', 'not_match', 'justification', 'canonical_matching'], 'network_rule': ['host', 'protocol', 'decision', 'justification'], 'host_executable': ['name', 'paths']}[name]
                starred = next((x for x in call.args if isinstance(x, ast.Starred)), None)
                if starred is None: starred = next((x for x in call.keywords if x.arg is None), None)
                if starred is not None: raise Invalid('unsupported-starlark', 'starred arguments are unsupported', starred.lineno)
                if len(call.args) > len(fields): raise Invalid('invalid-rule-arg', 'too many arguments')
                args = {fields[i]: value(x) for i, x in enumerate(call.args)}
                for kw in call.keywords:
                    if kw.arg not in fields or kw.arg in args: raise Invalid('invalid-rule-arg', 'unknown or duplicate argument: ' + kw.arg)
                    args[kw.arg] = value(kw.value)
                required = {'prefix_rule': ['pattern'], 'network_rule': ['host', 'protocol', 'decision'], 'host_executable': ['name', 'paths']}[name]
                if any(x not in args for x in required): raise Invalid('invalid-rule-arg', 'missing required argument')
                if 'justification' in args and args['justification'] is not None and (not isinstance(args['justification'], str) or not args['justification'].strip()): raise Invalid('invalid-justification', 'justification must be a non-blank string')
                if name == 'prefix_rule':
                    pattern = args['pattern']
                    if not isinstance(pattern, list) or not pattern: raise Invalid('invalid-pattern', 'pattern must be a non-empty list')
                    tokens = []
                    for part in pattern:
                        alts = [part] if isinstance(part, str) else part
                        if not isinstance(alts, list) or not alts or not all(isinstance(x, str) for x in alts): raise Invalid('invalid-pattern', 'pattern tokens must be strings or non-empty lists of strings')
                        tokens.append(PatternToken(tuple(alts)))
                    decision = 'allow' if args.get('decision') is None else args['decision']
                    if decision not in ('allow', 'prompt', 'forbidden'): raise Invalid('invalid-decision', "invalid prefix decision %r; 'deny' is only valid in network_rule; use 'forbidden'" % decision)
                    canonical = False if args.get('canonical_matching') is None else args['canonical_matching']
                    if type(canonical) is not bool: raise Invalid('invalid-rule-arg', 'canonical_matching must be a boolean')
                    examples = []
                    for key in ('match', 'not_match'):
                        if args.get(key) is None: continue
                        if not isinstance(args[key], list): raise Invalid('invalid-example', key + ' must be a list')
                        for raw in args[key]:
                            try: command = shlex.split(raw) if isinstance(raw, str) else raw
                            except ValueError: raise Invalid('invalid-example', 'invalid shell syntax in example')
                            if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command): raise Invalid('invalid-example', 'example must be a non-empty command')
                            examples.append((key, command))
                    rules = [PrefixRule((PatternToken((alt,)), *tokens[1:]), Decision(decision), args.get('justification'), canonical) for alt in tokens[0].alternatives]
                    policy.rules.extend(rules)
                    pending.append((filename, stmt.lineno, rules, examples))
                elif name == 'network_rule':
                    try: host = normalize_network_rule_host(args['host'])
                    except ValueError: raise Invalid('invalid-network-host', 'invalid network host')
                    protocol = args['protocol']
                    if protocol not in ('http', 'https', 'https_connect', 'http-connect', 'socks5_tcp', 'socks5_udp'): raise Invalid('invalid-protocol', 'invalid network protocol')
                    decision = args['decision']
                    if decision not in ('allow', 'prompt', 'forbidden', 'deny'): raise Invalid('invalid-decision', 'invalid network decision')
                    policy.network_rules.append(NetworkRule(host, args['host'], 'https' if protocol in ('https_connect', 'http-connect') else protocol, Decision('forbidden' if decision == 'deny' else decision), filename, stmt.lineno))
                else:
                    bare, paths = args['name'], args['paths']
                    if not isinstance(bare, str) or not is_valid_bare_executable_name(bare, windows) or not isinstance(paths, list): raise Invalid('invalid-host-executable', 'invalid executable name or paths')
                    cleaned = []
                    for path in paths:
                        if not isinstance(path, str) or not is_absolute_executable_path(path, windows) or not is_valid_bare_executable_name(extract_path_basename(path, windows), windows) or executable_lookup_key(extract_path_basename(path, windows), windows) != executable_lookup_key(bare, windows): raise Invalid('invalid-host-executable', 'invalid executable path')
                        if path not in cleaned: cleaned.append(path)
                    policy.host_executables_by_name[executable_lookup_key(bare, windows)] = tuple(cleaned)
            except Invalid as exc:
                fail(exc.check, exc.message, exc.line if exc.line is not None else stmt.lineno)
    for entry_file, line, rules, examples in pending:
        p = Policy(rules=rules, host_executables_by_name=policy.host_executables_by_name)
        for kind, command in examples:
            matched = bool(matches_for_command(p, command, True, windows))
            if kind == 'match' and not matched:
                policy.findings.append(Finding('example-match-unmatched', entry_file, line, 'match example did not match: ' + shlex.join(command)))
            if kind == 'not_match' and matched:
                policy.findings.append(Finding('example-not-match-matched', entry_file, line, 'not_match example matched: ' + shlex.join(command)))
    return policy
