# codex-execpolicy-check

Inspect Codex execution policies offline before relying on them.

[![Checks](https://github.com/bde-labs/codex-execpolicy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/codex-execpolicy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/codex-execpolicy-check codex-execpolicy-check samples/clean.rules
pipx install git+https://github.com/bde-labs/codex-execpolicy-check
python3 -B -m codex_execpolicy_check samples/clean.rules --commands-json samples/commands.json --resolve-host-executables
```

```text
rules: prefix=2 network=2 host_executables=1
network_domains: allowed=[api.example.com] denied=[blocked.example]
commands:
  - argv=["/usr/bin/git", "status"] decision=allow matches=1 resolved=/usr/bin/git
  - argv=["/usr/bin/git", "push", "origin", "main"] decision=forbidden matches=1 resolved=/usr/bin/git
  - argv=["/usr/local/bin/git", "status"] decision=no-match matches=0
  - argv=["curl", "https://api.example.com"] decision=no-match matches=0
summary: pass (0 findings)
```

```sh
python3 -B -m codex_execpolicy_check --managed samples/managed_base.rules samples/overlay_weakening.rules
```

```text
rules: prefix=2 network=2 host_executables=1
network_domains: allowed=[blocked.example] denied=[]
managed_audit: fail
findings:
  - managed-fallback-weakened <audit>: exact-path rule '/usr/bin/git push' (decision='allow') weakens managed basename rule 'git push' (decision='forbidden')
  - managed-host-executable-drift <audit>: host_executable declarations drift from managed requirements for: git
  - managed-network-denial-overridden <audit>: managed network denial for 'blocked.example' is not preserved in effective policy
  - network-host-override samples/overlay_weakening.rules:12: network_rule for 'Blocked.Example.:443' (normalized 'blocked.example') sets 'allow', overriding earlier 'forbidden' at samples/managed_base.rules:12
summary: fail (4 findings)
```

## What it checks

The tool validates declarative rules, checks examples, evaluates command vectors, flags network overrides and audits managed policy overlays. Use `--json` for machine-readable results and `--snapshot` for standalone effective policies.

## Scope and non-goals

Only a declarative subset of Starlark is accepted. Dynamic constructs are rejected, not executed. This tool does not execute commands or enforce a policy; verify behavior against the target Codex version before deployment.

## Contributing

Run `bash check` offline. Add focused tests for behavior changes.
