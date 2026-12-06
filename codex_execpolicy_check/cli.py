from __future__ import annotations
import json
import shlex
import sys
from typing import Callable, Optional
from .engine import audit_managed_requirements, check_network_traps, compiled_network_domains, evaluate_command, merge_overlay
from .parser import parse_rules_files

def run_cli(argv: list[str], read_file: Optional[Callable[[str], bytes]] = None, stdin_bytes: Optional[bytes] = None) -> tuple[int, str, str]:
    try:
        managed, snapshots, overlays, commands = [], [], [], []
        json_path = None
        windows = resolve = json_output = False
        i = 0
        while i < len(argv):
            arg = argv[i]
            if arg in ('--managed', '--snapshot', '--command', '--commands-json'):
                i += 1
                if i >= len(argv) or (argv[i].startswith('--')): raise ValueError('missing value for ' + arg)
                val = argv[i]
                if arg != '--command' and val == '-': raise ValueError('stdin is not allowed for ' + arg)
                if arg == '--managed': managed.append(val)
                elif arg == '--snapshot': snapshots.append(val)
                elif arg == '--commands-json':
                    if json_path is not None: raise ValueError('duplicate --commands-json')
                    json_path = val
                else:
                    try: cmd = shlex.split(val, posix=True)
                    except ValueError: raise ValueError('invalid command syntax')
                    if not cmd: raise ValueError('empty command')
                    commands.append(cmd)
            elif arg == '--windows': windows = True
            elif arg == '--resolve-host-executables': resolve = True
            elif arg == '--json': json_output = True
            elif arg.startswith('-') and arg != '-': raise ValueError('unknown option: ' + arg)
            else: overlays.append(arg)
            i += 1
        if not managed and not overlays: raise ValueError('no rules files')
        if overlays.count('-') > 1: raise ValueError('stdin may only be used once')
        if snapshots and (not managed or overlays): raise ValueError('--snapshot requires --managed and excludes overlay files')
        def load(path: str) -> str:
            if path == '-': data = stdin_bytes if stdin_bytes is not None else sys.stdin.buffer.read(1000001)
            elif read_file is not None: data = read_file(path)
            else:
                with open(path, 'rb') as f: data = f.read(1000001)
            if len(data) > 1000000: raise ValueError('input exceeds size limit: ' + path)
            if data.startswith(b'\xef\xbb\xbf'): raise ValueError('UTF-8 BOM is not supported: ' + path)
            try: return data.decode('utf-8')
            except UnicodeDecodeError: raise ValueError('invalid UTF-8: ' + path)
        if json_path is not None:
            try: extra = json.loads(load(json_path))
            except json.JSONDecodeError: raise ValueError('invalid commands JSON')
            if not isinstance(extra, list) or any(not isinstance(c, list) or not c or not all(isinstance(x, str) for x in c) for c in extra): raise ValueError('commands JSON must contain non-empty arrays of strings')
            commands.extend(extra)
        base = parse_rules_files([(p, load(p)) for p in managed], windows) if managed else None
        if snapshots: policy = parse_rules_files([(p, load(p)) for p in snapshots], windows)
        elif managed and overlays: policy = merge_overlay(base, parse_rules_files([(p, load(p)) for p in overlays], windows))
        elif managed: policy = base
        else: policy = parse_rules_files([(p, load(p)) for p in overlays], windows)
        audits = audit_managed_requirements(policy, base, windows) if managed else []
        findings = sorted(policy.findings + ([] if not snapshots else base.findings) + check_network_traps(policy) + audits, key=lambda f: (f.file, f.line, f.check_id, f.message))
        allowed, denied = compiled_network_domains(policy)
        evaluations = [evaluate_command(policy, c, resolve, windows) for c in commands]
        payload = {'ok': not findings, 'rules': {'prefix': len(policy.rules), 'network': len(policy.network_rules), 'hostExecutables': len(policy.host_executables_by_name)}, 'networkDomains': {'allowed': allowed, 'denied': denied}, 'commands': [{'argv': e.argv, 'decision': e.decision.value if e.decision else None, 'matchedRules': [dict({'matchedPrefix': list(m.matched_prefix), 'decision': m.rule.decision.value}, **({'resolvedProgram': m.resolved_program} if m.resolved_program else {}), **({'justification': m.rule.justification} if m.rule.justification is not None else {})) for m in e.matches]} for e in evaluations], 'managedAudit': {'checked': bool(managed), 'preservesManagedRequirements': not audits if managed else None}, 'findings': [{'checkId': f.check_id, 'file': f.file, 'line': f.line, 'message': f.message} for f in findings]}
        if json_output: output = json.dumps(payload, ensure_ascii=False, indent=2) + '\n'
        else:
            lines = ['rules: prefix=%d network=%d host_executables=%d' % (len(policy.rules), len(policy.network_rules), len(policy.host_executables_by_name)), 'network_domains: allowed=[%s] denied=[%s]' % (', '.join(allowed), ', '.join(denied))]
            if managed: lines.append('managed_audit: ' + ('fail' if audits else 'pass'))
            if evaluations:
                lines.append('commands:')
                for e in evaluations:
                    line = '  - argv=%s decision=%s matches=%d' % (json.dumps(e.argv, ensure_ascii=False), e.decision.value if e.decision else 'no-match', len(e.matches))
                    if e.matches and e.matches[0].resolved_program: line += ' resolved=' + e.matches[0].resolved_program
                    lines.append(line)
            if findings:
                lines.append('findings:')
                lines.extend('  - %s %s: %s' % (f.check_id, ('%s:%d' % (f.file, f.line)) if f.file else '<audit>', f.message) for f in findings)
            lines.append('summary: %s (%d findings)' % ('fail' if findings else 'pass', len(findings)))
            output = '\n'.join(lines) + '\n'
        return (1 if findings else 0), output, ''
    except (ValueError, OSError) as exc:
        return 2, '', 'error: %s\n' % exc

def main(argv: Optional[list[str]] = None) -> int:
    code, out, err = run_cli(sys.argv[1:] if argv is None else argv)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code
