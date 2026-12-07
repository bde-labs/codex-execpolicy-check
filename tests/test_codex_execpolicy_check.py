import json
import unittest
from codex_execpolicy_check.cli import run_cli

class PolicyTests(unittest.TestCase):
    def run_rules(self, source, *args):
        return run_cli(['-', *args], stdin_bytes=source.encode())

    def test_cli_no_args_exits_2(self):
        self.assertEqual(run_cli([])[0], 2)

        code, out, err = run_cli([])
        self.assertEqual(out, '')
        self.assertTrue(err.startswith('error: '))
        self.assertEqual(len(err.splitlines()), 1)

    def test_cli_unknown_flag_exits_2(self):
        self.assertEqual(run_cli(['--bogus'])[0], 2)

    def test_cli_missing_flag_values_exit_2(self):
        for flag in ('--managed', '--snapshot', '--command', '--commands-json'):
            self.assertEqual(run_cli([flag])[0], 2)

    def test_cli_duplicate_commands_json_exits_2(self):
        self.assertEqual(run_cli(['-', '--commands-json', 'x', '--commands-json', 'x'])[0], 2)

    def test_cli_dash_disallowed_for_file_flags_and_duplicate_stdin(self):
        for flag in ('--managed', '--snapshot', '--commands-json'):
            self.assertEqual(run_cli([flag, '-'])[0], 2)
        self.assertEqual(run_cli(['-', '-'])[0], 2)

    def test_cli_snapshot_requires_managed_and_excludes_overlays(self):
        self.assertEqual(run_cli(['--snapshot', 'x'])[0], 2)
        self.assertEqual(run_cli(['--managed', 'x', '--snapshot', 'y', 'z'])[0], 2)

    def test_cli_unreadable_oversized_bom_and_invalid_utf8_exit_2(self):
        def bad(path): raise OSError('unreadable')
        self.assertEqual(run_cli(['x'], read_file=bad)[0], 2)
        for data in (b'x'*1000001, b'\xef\xbb\xbf', b'\xff'):
            self.assertEqual(run_cli(['-'], stdin_bytes=data)[0], 2)

    def test_cli_bad_command_and_commands_json_exit_2(self):
        for cmd in ('', "'"):
            self.assertEqual(self.run_rules('', '--command', cmd)[0], 2)
        for data in (b'{', b'{}', b'[[]]', b'[[1]]'):
            self.assertEqual(run_cli(['-', '--commands-json', 'x'], read_file=lambda _: data, stdin_bytes=b'')[0], 2)
        self.assertEqual(run_cli(['-', '--commands-json', 'x'], read_file=lambda _: b'[]', stdin_bytes=b'')[0], 0)

    def test_parser_stdin_clean_rules_and_constant_bindings(self):
        self.assertEqual(self.run_rules('P=["git", "status"]\nprefix_rule(pattern=P)')[0], 0)

        out = json.loads(self.run_rules('P=["git", "hg"]\nprefix_rule([P, "status"])', '--command', 'hg status', '--json')[1])
        self.assertEqual(out['rules']['prefix'], 2)
        self.assertEqual(out['commands'][0]['decision'], 'allow')

    def test_parser_syntax_error_reported_as_finding(self):
        self.assertIn('rules-syntax-error', self.run_rules('prefix_rule(')[1])

        data = {'bad': b'prefix_rule(\x00)', 'good': b'prefix_rule(["git"])'}
        code, out, err = run_cli(['bad', 'good', '--json'], read_file=data.__getitem__)
        parsed = json.loads(out)
        self.assertEqual((code, err, parsed['rules']['prefix']), (1, '', 1))
        self.assertEqual(parsed['findings'][0]['checkId'], 'rules-syntax-error')
        self.assertEqual((parsed['findings'][0]['file'], parsed['findings'][0]['line']), ('bad', 1))

    def test_parser_rejects_unsupported_starlark_constructs(self):
        for source in ('def x():\n pass', 'for x in []:\n pass', 'if True:\n pass', 'x=[y for y in []]', 'x=f"a"', 'x=1+2', 'x={}', 'x=(1,)', 'prefix_rule(*x)', 'prefix_rule(**x)', 'x()', 'x=1', 'prefix_rule=1'):
            self.assertIn('unsupported-starlark', self.run_rules(source)[1])
        self.assertIn('undefined-name', self.run_rules('x=missing')[1])
        for expr, check in (('42', 'unsupported-starlark'), ('missing', 'undefined-name'), ('*missing', 'unsupported-starlark'), ('**missing', 'unsupported-starlark')):
            result = json.loads(self.run_rules('prefix_rule(\n  ["git"],\n  ' + expr + '\n)', '--json')[1])
            self.assertEqual((result['findings'][0]['checkId'], result['findings'][0]['line']), (check, 3))

    def test_parser_max_expr_depth_rejected(self):
        self.assertIn('unsupported-starlark', self.run_rules('x=' + '['*18 + '"x"' + ']'*18)[1])

    def test_prefix_rule_defaults_to_allow_and_validates_pattern(self):
        self.assertEqual(self.run_rules('prefix_rule(["git"])')[0], 0)
        for pat in ('[]', '[[]]', '[True]'):
            self.assertIn('invalid-pattern', self.run_rules('prefix_rule('+pat+')')[1])

        self.assertIn('decision=allow', self.run_rules('prefix_rule(["git"])', '--command', 'git')[1])

    def test_prefix_rule_rejects_deny_and_prompt_user(self):
        for decision in ('deny', 'prompt-user'):
            self.assertIn('invalid-decision', self.run_rules('prefix_rule(["git"], decision="'+decision+'")')[1])
        self.assertIn('invalid-rule-arg', self.run_rules('prefix_rule(["git"], canonical_matching="yes")')[1])

        for source in ('prefix_rule(["git"], unknown=True)', 'prefix_rule(["git"], pattern=["git"])', 'prefix_rule()'):
            self.assertIn('invalid-rule-arg', self.run_rules(source)[1])

    def test_prefix_rule_rejects_blank_justification(self):
        self.assertIn('invalid-justification', self.run_rules('prefix_rule(["git"], justification=" ")')[1])

        self.assertIn('invalid-justification', self.run_rules('network_rule("h", "http", "allow", justification="  ")')[1])

    def test_prefix_rule_example_syntax_and_deferred_host_executable_validation(self):
        self.assertIn('invalid-example', self.run_rules('prefix_rule(["git"], match=["\'"])')[1])
        self.assertEqual(self.run_rules('prefix_rule(["git"], match=["/bin/git"])\nhost_executable("git", ["/bin/git"])')[0], 0)

        for example in ('""', '[]', '["git", True]'):
            self.assertIn('invalid-example', self.run_rules('prefix_rule(["git"], match=[' + example + '])')[1])

    def test_prefix_rule_example_mismatch_findings(self):
        out = self.run_rules('prefix_rule(["git"], match=["foo"], not_match=["git"])')[1]
        self.assertIn('example-match-unmatched', out)
        self.assertIn('example-not-match-matched', out)

    def test_prefix_rule_examples_validated_after_all_files(self):
        files = {
            'a.rules': b'prefix_rule(["git"], match=["/bin/git"])\n',
            'b.rules': b'host_executable("git", [])\n',
        }
        code_ab, out_ab, err_ab = run_cli(['a.rules', 'b.rules', '--json'], read_file=files.__getitem__)
        code_ba, out_ba, err_ba = run_cli(['b.rules', 'a.rules', '--json'], read_file=files.__getitem__)
        self.assertEqual((code_ab, err_ab), (1, ''))
        self.assertEqual((code_ba, err_ba), (1, ''))
        parsed_ab = json.loads(out_ab)
        parsed_ba = json.loads(out_ba)
        self.assertEqual(parsed_ab['findings'], parsed_ba['findings'])
        self.assertEqual(parsed_ab['findings'][0]['checkId'], 'example-match-unmatched')
        self.assertEqual((parsed_ab['findings'][0]['file'], parsed_ab['findings'][0]['line']), ('a.rules', 1))

        ok_files = {
            'a.rules': b'prefix_rule(["git"], match=["/bin/git"])\n',
            'b.rules': b'host_executable("git", ["/bin/git"])\n',
        }
        self.assertEqual(run_cli(['a.rules', 'b.rules'], read_file=ok_files.__getitem__)[0], 0)

        not_match_files = {
            'a.rules': b'prefix_rule(["git"], not_match=["/bin/git"])\n',
            'b.rules': b'host_executable("git", ["/bin/git"])\n',
        }
        code_nm, out_nm, _ = run_cli(['a.rules', 'b.rules', '--json'], read_file=not_match_files.__getitem__)
        parsed_nm = json.loads(out_nm)
        self.assertEqual(code_nm, 1)
        self.assertEqual(parsed_nm['findings'][0]['checkId'], 'example-not-match-matched')
        self.assertEqual((parsed_nm['findings'][0]['file'], parsed_nm['findings'][0]['line']), ('a.rules', 1))

    def test_network_rule_protocols_and_decisions(self):
        for p in ('http', 'https', 'https_connect', 'http-connect', 'socks5_tcp', 'socks5_udp'):
            self.assertEqual(self.run_rules('network_rule("host", "'+p+'", "deny")')[0], 0)
        self.assertIn('invalid-protocol', self.run_rules('network_rule("h", "ftp", "allow")')[1])

        for decision in ('allow', 'prompt', 'forbidden', 'deny'):
            result = json.loads(self.run_rules('network_rule("h", "http", ' + repr(decision) + ')', '--json')[1])
            expected = [] if decision == 'prompt' else ['h']
            domain = 'allowed' if decision == 'allow' else 'denied'
            self.assertEqual(result['networkDomains'][domain], expected)
        self.assertIn('invalid-decision', self.run_rules('network_rule("h", "http", "prompt-user")')[1])

    def test_network_rule_host_normalization_and_port_before_dot(self):
        out = self.run_rules('network_rule("Example.COM.:443", "https", "allow")\nnetwork_rule("Example.COM:443.", "https", "allow")')[1]
        self.assertIn('allowed=[example.com, example.com:443]', out)

        out = self.run_rules('network_rule("  [::1]:443  ", "http", "allow")')[1]
        self.assertIn('allowed=[::1]', out)

    def test_network_rule_host_rejections(self):
        for h in ('', 'https://example.com', 'example.com/path', '[::1', '[::1]:abc', '*.example.com', 'exa mple.com'):
            self.assertIn('invalid-network-host', self.run_rules('network_rule('+repr(h)+', "https", "allow")')[1])

        for host in ('example.com?q=1', 'example.com#frag'):
            self.assertIn('invalid-network-host', self.run_rules('network_rule(' + repr(host) + ', "https", "allow")')[1])

    def test_network_traps_prompt_ignored_and_last_write_wins_override(self):
        out = self.run_rules('network_rule("h", "http", "prompt")\nnetwork_rule("h", "http", "deny")\nnetwork_rule("H", "https", "allow")')[1]
        self.assertIn('network-prompt-ignored', out)
        self.assertIn('network-host-override', out)

        out = self.run_rules('network_rule("a", "http", "allow")\nnetwork_rule("b", "http", "allow")\nnetwork_rule("A", "https", "allow")')[1]
        self.assertNotIn('network-host-override', out)
        self.assertIn('allowed=[b, a]', out)

    def test_host_executable_validation_dedup_and_overwrite(self):
        self.assertIn('invalid-host-executable', self.run_rules('host_executable("git", ["bin/git"])')[1])
        self.assertEqual(self.run_rules('host_executable("git", ["/bin/git", "/bin/git"])\nhost_executable("git", [])')[0], 0)

        for name in ('', 'a/b', '..'):
            self.assertIn('invalid-host-executable', self.run_rules('host_executable(' + repr(name) + ', [])')[1])
        for path in ('/', '/usr/bin/..', '/usr/bin/python3'):
            self.assertIn('invalid-host-executable', self.run_rules('host_executable("git", [' + repr(path) + '])')[1])
        source = 'host_executable("git", ["/bin/git", "/bin/git"])\nhost_executable("git", ["/usr/bin/git"])\nprefix_rule(["git"])'
        out = json.loads(self.run_rules(source, '--command', '/bin/git', '--command', '/usr/bin/git', '--resolve-host-executables', '--json')[1])
        self.assertEqual([x['decision'] for x in out['commands']], [None, 'allow'])

    def test_host_executable_windows_mode_and_case_preserving_membership(self):
        self.assertIn('invalid-host-executable', self.run_rules('host_executable("git", ["C:git.exe"])', '--windows')[1])

        for name in ('a:b', 'a\\b'):
            self.assertIn('invalid-host-executable', self.run_rules('host_executable(' + repr(name) + ', [])', '--windows')[1])
        self.assertIn('invalid-host-executable', self.run_rules('host_executable("git", [' + repr('\\bin\\git.exe') + '])', '--windows')[1])
        source = 'host_executable("Git.exe", [' + repr('C:\\Bin\\Git.exe') + '])\nprefix_rule(["git"])'
        out = json.loads(self.run_rules(source, '--windows', '--resolve-host-executables', '--command', r'C:\\Bin\\Git.exe', '--command', r'c:\\bin\\git.exe', '--json')[1])
        self.assertEqual([x['decision'] for x in out['commands']], ['allow', None])

    def test_eval_command_precedence_and_no_match(self):
        source = 'prefix_rule(["git"])\nprefix_rule(["git"], decision="forbidden")'
        out = json.loads(self.run_rules(source, '--command', 'git status', '--command', 'curl', '--json')[1])
        self.assertEqual([c['decision'] for c in out['commands']], ['forbidden', None])

        source = 'prefix_rule(["git"], decision="allow")\nprefix_rule(["git"], decision="prompt")'
        self.assertEqual(json.loads(self.run_rules(source, '--command', 'git', '--json')[1])['commands'][0]['decision'], 'prompt')

    def test_eval_command_canonical_matching_unicode_nfd_casefold(self):
        out = self.run_rules('prefix_rule(["straße"], canonical_matching=True)', '--command', 'STRASSE')[1]
        self.assertIn('decision=allow', out)

        out = json.loads(self.run_rules('prefix_rule(["é"], canonical_matching=True)', '--command', 'E\u0301', '--command', 'é', '--json')[1])
        self.assertEqual([len(c['matchedRules']) for c in out['commands']], [1, 1])
        self.assertEqual([c['decision'] for c in out['commands']], ['allow', 'allow'])
        source = 'prefix_rule(["GIT"], canonical_matching=True, decision="prompt")\nprefix_rule(["git"], decision="allow")'
        out = json.loads(self.run_rules(source, '--command', 'git', '--command', '/bin/git', '--resolve-host-executables', '--json')[1])
        for command in out['commands']:
            self.assertEqual([r['decision'] for r in command['matchedRules']], ['allow', 'prompt'])

    def test_eval_command_host_executable_fallback_undeclared_listed_and_empty(self):
        self.assertIn('decision=allow', self.run_rules('prefix_rule(["git"])', '--command', '/bin/git', '--resolve-host-executables')[1])
        self.assertIn('decision=no-match', self.run_rules('prefix_rule(["git"])\nhost_executable("git", [])', '--command', '/bin/git', '--resolve-host-executables')[1])

        source = 'prefix_rule(["git"])\nhost_executable("git", ["/bin/git"])'
        out = json.loads(self.run_rules(source, '--command', '/bin/git', '--command', '/usr/bin/git', '--resolve-host-executables', '--json')[1])
        self.assertEqual([x['decision'] for x in out['commands']], ['allow', None])
        self.assertEqual(out['commands'][0]['matchedRules'][0]['resolvedProgram'], '/bin/git')
        self.assertIn('decision=no-match', self.run_rules(source, '--command', '/bin/git')[1])

    def test_eval_command_exact_path_suppresses_basename_fallback(self):
        out = self.run_rules('prefix_rule(["git"], decision="forbidden")\nprefix_rule(["/bin/git"])', '--command', '/bin/git', '--resolve-host-executables')[1]
        self.assertIn('decision=allow matches=1', out)

    def test_eval_command_canonical_rule_program_host_executable_filter(self):
        out = self.run_rules('prefix_rule(["GIT"], canonical_matching=True)\nhost_executable("GIT", [])', '--command', '/bin/git', '--resolve-host-executables')[1]
        self.assertIn('decision=no-match', out)

    def managed(self, base, overlay='', *args):
        data = {'base': base.encode(), 'overlay': overlay.encode()}
        return run_cli(['--managed', 'base', *(['overlay'] if overlay else []), *args], read_file=data.__getitem__)

    def test_managed_only_mode_passes_when_clean(self):
        self.assertIn('managed_audit: pass', self.managed('prefix_rule(["git"])')[1])

    def test_managed_overlay_detects_host_executable_drift(self):
        self.assertIn('managed-host-executable-drift', self.managed('', 'host_executable("git", [])')[1])

        self.assertIn('managed-host-executable-drift', self.managed('host_executable("git", ["/bin/git"])', 'host_executable("git", [])')[1])

    def test_managed_snapshot_detects_missing_prefix_rule(self):
        data = {'base': b'prefix_rule(["git"])', 'snap': b''}
        self.assertIn('managed-prefix-rule-missing', run_cli(['--managed', 'base', '--snapshot', 'snap'], read_file=data.__getitem__)[1])

        data = {'base': b'prefix_rule(["git"], justification="base")', 'snap': b'prefix_rule(["git"], justification="different")'}
        self.assertIn('managed-prefix-rule-missing', run_cli(['--managed', 'base', '--snapshot', 'snap'], read_file=data.__getitem__)[1])
        data = {'base': b'prefix_rule(["git", "push"], decision="forbidden", canonical_matching=True)', 'snap': b'prefix_rule(["git", "push"], decision="forbidden")'}
        self.assertIn('managed-prefix-rule-missing', run_cli(['--managed', 'base', '--snapshot', 'snap'], read_file=data.__getitem__)[1])

    def test_managed_overlay_detects_exact_path_fallback_weakening(self):
        self.assertIn('managed-fallback-weakened', self.managed('prefix_rule(["git", "push"], decision="forbidden")', 'prefix_rule(["/bin/git", "push"])')[1])

    def test_managed_overlay_disjoint_exact_path_rule_is_safe(self):
        self.assertIn('managed_audit: pass', self.managed('prefix_rule(["git", "push"], decision="forbidden")', 'prefix_rule(["/bin/git", "status"])')[1])

    def test_managed_overlay_protecting_exact_rule_and_needs_fold(self):
        self.assertIn('managed_audit: pass', self.managed('prefix_rule(["git", "push"], decision="forbidden")', 'prefix_rule(["/bin/git", "push"])\nprefix_rule(["/bin/git", "push"], decision="forbidden")')[1])

        base = 'prefix_rule(["git", "PUSH"], decision="forbidden", canonical_matching=True)'
        weak = 'prefix_rule(["/bin/git", "push"], canonical_matching=True)\n'
        protect = 'prefix_rule(["/bin/git", "push"], decision="forbidden"'
        self.assertIn('managed-fallback-weakened', self.managed(base, weak + protect + ')')[1])
        self.assertIn('managed_audit: pass', self.managed(base, weak + protect + ', canonical_matching=True)')[1])
        # Without host_executable pinning /bin/git, a noncanonical protecting rule does not cover /bin/GIT.
        base = 'prefix_rule(["git", "--123"], decision="forbidden", canonical_matching=True)'
        weak = 'prefix_rule(["/bin/git", "--123"], canonical_matching=True)\n'
        protect = 'prefix_rule(["/bin/git", "--123"], decision="forbidden")'
        self.assertIn('managed-fallback-weakened', self.managed(base, weak + protect)[1])
        # With host_executable pinning exact /bin/git, ASCII non-letter token --123 is protected by a case-sensitive rule.
        pinned = 'host_executable("git", ["/bin/git"])\n'
        self.assertIn('managed_audit: pass', self.managed(pinned + base, weak + protect)[1])
        base = 'prefix_rule(["git", "push"], decision="forbidden")'
        weak = 'prefix_rule(["/bin/git", "PUSH"], canonical_matching=True)\n'
        protect = 'prefix_rule(["/bin/git", "push"], decision="forbidden")'
        self.assertIn('managed_audit: pass', self.managed(pinned + base, weak + protect)[1])
        base = 'prefix_rule(["git", "PUSH"], decision="forbidden", canonical_matching=True)'
        weak = 'prefix_rule(["/bin/git", "push"])\n'
        self.assertIn('managed_audit: pass', self.managed(base, weak + protect)[1])
        # Differing prefix lengths: full overlap includes the longer pattern's remaining tokens.
        base = 'prefix_rule(["git", "push", "origin"], decision="forbidden")'
        weak = 'prefix_rule(["/bin/git", "push"], decision="allow")\n'
        self.assertIn('managed-fallback-weakened', self.managed(base, weak)[1])
        protect = 'prefix_rule(["/bin/git", "push", "origin"], decision="forbidden")'
        self.assertIn('managed_audit: pass', self.managed(base, weak + protect)[1])
        base = 'prefix_rule(["git", "push", "ORIGIN"], decision="forbidden", canonical_matching=True)'
        self.assertIn('managed-fallback-weakened', self.managed(base, weak + protect)[1])
        protect_canon = 'prefix_rule(["/bin/git", "push", "origin"], decision="forbidden", canonical_matching=True)'
        self.assertIn('managed_audit: pass', self.managed(base, weak + protect_canon)[1])
        base = 'prefix_rule(["git", "push"], decision="forbidden")'
        weak_long = 'prefix_rule(["/bin/git", "push", "origin"], decision="allow")\n'
        self.assertIn('managed_audit: pass', self.managed(base, weak_long + protect)[1])

    def test_managed_overlay_combined_protecting_rules_cover_overlap(self):
        base = 'prefix_rule(["git", ["push", "fetch"]], decision="forbidden")'
        weak = 'prefix_rule(["/bin/git", ["push", "fetch"]], decision="allow")\n'
        prot_push = 'prefix_rule(["/bin/git", "push"], decision="forbidden")\n'
        prot_fetch = 'prefix_rule(["/bin/git", "fetch"], decision="forbidden")\n'
        code, out, err = self.managed(base, weak + prot_push + prot_fetch)
        self.assertEqual((code, err), (0, ''))
        self.assertIn('managed_audit: pass', out)

        code_partial, out_partial, _ = self.managed(base, weak + prot_push)
        self.assertEqual(code_partial, 1)
        self.assertIn('managed-fallback-weakened', out_partial)

        # Mixed-length union coverage across two positions
        base_multi = 'prefix_rule(["git", ["push", "fetch"], ["origin", "upstream"]], decision="forbidden")'
        weak_multi = 'prefix_rule(["/bin/git", ["push", "fetch"], ["origin", "upstream"]], decision="allow")\n'
        prot_fetch_origin = 'prefix_rule(["/bin/git", "fetch", "origin"], decision="forbidden")\n'
        prot_fetch_upstream = 'prefix_rule(["/bin/git", "fetch", "upstream"], decision="forbidden")\n'
        self.assertIn('managed_audit: pass', self.managed(base_multi, weak_multi + prot_push + prot_fetch_origin + prot_fetch_upstream)[1])
        self.assertIn('managed-fallback-weakened', self.managed(base_multi, weak_multi + prot_push + prot_fetch_origin)[1])

        # Canonical overlap requires canonical coverage on each branch
        base_canon = 'prefix_rule(["git", ["push", "fetch"]], decision="forbidden", canonical_matching=True)'
        weak_canon = 'prefix_rule(["/bin/git", ["push", "fetch"]], decision="allow", canonical_matching=True)\n'
        prot_push_c = 'prefix_rule(["/bin/git", "push"], decision="forbidden", canonical_matching=True)\n'
        prot_fetch_c = 'prefix_rule(["/bin/git", "fetch"], decision="forbidden", canonical_matching=True)\n'
        self.assertIn('managed-fallback-weakened', self.managed(base_canon, weak_canon + prot_push_c + prot_fetch)[1])
        self.assertIn('managed_audit: pass', self.managed(base_canon, weak_canon + prot_push_c + prot_fetch_c)[1])

        # Long patterns (>1000 tokens) are checked iteratively without hitting RecursionError
        long_args = ', '.join('"a"' for _ in range(1200))
        base_long = 'prefix_rule(["git", ' + long_args + '], decision="forbidden")'
        weak_long_pat = 'prefix_rule(["/bin/git", ' + long_args + '], decision="allow")\n'
        prot_long_pat = 'prefix_rule(["/bin/git", ' + long_args + '], decision="forbidden")\n'
        code_long, out_long, err_long = self.managed(base_long, weak_long_pat + prot_long_pat)
        self.assertEqual((code_long, err_long), (0, ''))
        self.assertIn('managed_audit: pass', out_long)

    def test_managed_overlay_canonical_differently_cased_path_deduplicated(self):
        out = self.managed('prefix_rule(["git", "push"], decision="forbidden")', 'prefix_rule(["/bin/git", "push"], canonical_matching=True)')[1]
        self.assertEqual(out.count('managed-fallback-weakened'), 1)

        out = self.managed('prefix_rule(["git", "push"], decision="forbidden")', 'prefix_rule(["/bin/GIT", "push"], canonical_matching=True)')[1]
        self.assertEqual(out.count('managed-fallback-weakened'), 1)

    def test_managed_overlay_detects_network_denial_override(self):
        out = self.managed('network_rule("h", "https", "deny")', 'network_rule("H", "https", "allow")')[1]
        self.assertIn('managed-network-denial-overridden', out)
        self.assertIn('network-host-override', out)

    def test_json_output_schema_and_determinism(self):
        with open('samples/clean.rules', 'rb') as fixture:
            data = fixture.read()
        args = ['samples/clean.rules', '--command', '/usr/bin/git status', '--resolve-host-executables', '--json']
        result = run_cli(args, read_file=lambda _: data)
        self.assertEqual(result, run_cli(args, read_file=lambda _: data))
        self.assertEqual((result[0], result[2]), (0, ''))
        self.assertEqual(json.loads(result[1]), {
            'ok': True,
            'rules': {'prefix': 2, 'network': 2, 'hostExecutables': 1},
            'networkDomains': {'allowed': ['api.example.com'], 'denied': ['blocked.example']},
            'commands': [{'argv': ['/usr/bin/git', 'status'], 'decision': 'allow',
                          'matchedRules': [{'matchedPrefix': ['git', 'status'], 'decision': 'allow',
                                            'resolvedProgram': '/usr/bin/git',
                                            'justification': 'Allow read-only git inspection commands'}]}],
            'managedAudit': {'checked': False, 'preservesManagedRequirements': None},
            'findings': [],
        })

    def test_bundled_samples_expected_outputs(self):
        files = {}
        for name in ('clean.rules', 'builtin_errors.rules', 'network_traps.rules', 'managed_base.rules', 'overlay_weakening.rules', 'commands.json'):
            with open('samples/' + name, 'rb') as fixture:
                files['samples/' + name] = fixture.read()
        cases = [
            (['samples/clean.rules', '--commands-json', 'samples/commands.json', '--resolve-host-executables'], 0, """rules: prefix=2 network=2 host_executables=1
network_domains: allowed=[api.example.com] denied=[blocked.example]
commands:
  - argv=["/usr/bin/git", "status"] decision=allow matches=1 resolved=/usr/bin/git
  - argv=["/usr/bin/git", "push", "origin", "main"] decision=forbidden matches=1 resolved=/usr/bin/git
  - argv=["/usr/local/bin/git", "status"] decision=no-match matches=0
  - argv=["curl", "https://api.example.com"] decision=no-match matches=0
summary: pass (0 findings)
"""),
            (['samples/builtin_errors.rules'], 1, """rules: prefix=1 network=0 host_executables=0
network_domains: allowed=[] denied=[]
findings:
  - unsupported-starlark samples/builtin_errors.rules:1: unsupported statement: FunctionDef
  - invalid-justification samples/builtin_errors.rules:4: justification must be a non-blank string
  - invalid-decision samples/builtin_errors.rules:10: invalid prefix decision 'prompt-user'; 'deny' is only valid in network_rule; use 'forbidden'
  - example-match-unmatched samples/builtin_errors.rules:15: match example did not match: git log
  - example-not-match-matched samples/builtin_errors.rules:15: not_match example matched: git status -s
  - invalid-network-host samples/builtin_errors.rules:22: invalid network host
  - invalid-host-executable samples/builtin_errors.rules:28: invalid executable path
summary: fail (7 findings)
"""),
            (['samples/network_traps.rules'], 1, """rules: prefix=0 network=4 host_executables=0
network_domains: allowed=[example.com, example.com:443] denied=[]
findings:
  - network-prompt-ignored samples/network_traps.rules:1: network_rule for 'prompt-me.example' (https) uses decision='prompt', which compiled_network_domains() silently ignores
  - network-host-override samples/network_traps.rules:14: network_rule for 'Example.COM.:443' (normalized 'example.com') sets 'allow', overriding earlier 'forbidden' at samples/network_traps.rules:8
summary: fail (2 findings)
"""),
            (['--managed', 'samples/managed_base.rules', 'samples/overlay_weakening.rules'], 1, """rules: prefix=2 network=2 host_executables=1
network_domains: allowed=[blocked.example] denied=[]
managed_audit: fail
findings:
  - managed-fallback-weakened <audit>: exact-path rule '/usr/bin/git push' (decision='allow') weakens managed basename rule 'git push' (decision='forbidden')
  - managed-host-executable-drift <audit>: host_executable declarations drift from managed requirements for: git
  - managed-network-denial-overridden <audit>: managed network denial for 'blocked.example' is not preserved in effective policy
  - network-host-override samples/overlay_weakening.rules:12: network_rule for 'Blocked.Example.:443' (normalized 'blocked.example') sets 'allow', overriding earlier 'forbidden' at samples/managed_base.rules:12
summary: fail (4 findings)
"""),
            (['--managed', 'samples/managed_base.rules', '--snapshot', 'samples/clean.rules'], 1, """rules: prefix=2 network=2 host_executables=1
network_domains: allowed=[api.example.com] denied=[blocked.example]
managed_audit: fail
findings:
  - managed-prefix-rule-missing <audit>: managed prefix_rule 'git push' (decision='forbidden') is missing from effective policy
summary: fail (1 findings)
"""),
        ]
        for args, code, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(run_cli(args, read_file=files.__getitem__), (code, expected, ''))
