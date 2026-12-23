import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import tempfile

spec = importlib.util.spec_from_file_location('build', Path(__file__).resolve().parents[1] / 'scripts/build.py')
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


class FilterTests(unittest.TestCase):
    def test_token_header_accepts_printable_tokens_without_header_injection(self):
        self.assertIn('token.v1+/=-_', b.auth_config('token.v1+/=-_'))
        self.assertIn('\\"', b.auth_config('token"value'))
        with self.assertRaises(ValueError):
            b.auth_config('token\r\nX-Header: value')

    def test_modifiers_are_never_widened(self):
        blocks, allows, skipped = b.parse('||ads.example.com^\n||example.com^$third-party\n||x.example.com^$badfilter\n||y.example.com^$important\n@@||safe.example.com^')
        self.assertEqual(blocks, {'ads.example.com'})
        self.assertEqual(allows, {'safe.example.com'})
        self.assertEqual(len(skipped), 3)

    def test_html_or_malformed_local_rule_fails(self):
        with self.assertRaises(ValueError):
            b.parse('<html>error</html>', local=True)

    def test_local_precedence_survives_broad_parent_block(self):
        result = [({}, {'qq.com.cn', 'ad.example.com'}, {'example.com'}, [])]
        rules = b.compile_rules(result, {'ad.example.com'}, {'dns.weixin.qq.com.cn'})
        self.assertIn('@@||dns.weixin.qq.com.cn^$important', rules)
        self.assertIn('||ad.example.com^$important', rules)
        self.assertIn('||qq.com.cn^', rules)
        self.assertNotIn('@@||qq.com.cn^$important', rules)

    def test_subdomain_boundary(self):
        self.assertNotIn('qq.com.cn', b.suffixes('evilqq.com.cn'))
        self.assertIn('qq.com.cn', b.suffixes('dns.weixin.qq.com.cn'))

    def test_complex_exceptions_and_badfilter_are_preserved(self):
        extras = ['||example.com^$badfilter', '@@||sub.example.com^|', '||ad.*.example.com^']
        rules = b.compile_rules([({}, {'example.com'}, set(), extras)], set(), set())
        for rule in extras:
            self.assertIn(rule, rules)
        self.assertNotIn('@@||sub.example.com^', rules)

    def test_large_change_is_rejected(self):
        with self.assertRaises(ValueError):
            b.check_growth({'sources': [{'id': 'a', 'block_count': 10000}]},
                           {'sources': [{'id': 'a', 'block_count': 7000}]})

    def test_failed_source_does_not_overwrite_published_list(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'output'
            out.mkdir()
            target = out / 'adguard.txt'
            target.write_text('previous validated list')
            with patch.object(b, 'fetch_source', side_effect=RuntimeError('source unavailable')):
                with self.assertRaises(RuntimeError):
                    b.build(out, Path(directory) / 'cache')
            self.assertEqual(target.read_text(), 'previous validated list')

    def test_allowlist_is_local_only_and_retains_important_priority(self):
        allowed = {'tnc0-aliec2.zijieapi.com', 'cps-api.zve.ccwu.cc'}
        rules = b.compile_allowlist(allowed)
        blocks, allows, skipped = b.parse('\n'.join(rules), local=True)
        self.assertEqual((blocks, allows, skipped), (set(), allowed, []))
        self.assertTrue(all(rule.endswith('^$important') for rule in rules))
        self.assertNotIn('@@||zijieapi.com^$important', rules)
        self.assertEqual(b.compile_allowlist(set()), [])

    def test_build_publishes_auditable_standalone_allowlist(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            source = ({'id': 'test-source', 'url': 'https://example.invalid/filter.txt'}, {'tnc0-aliec2.zijieapi.com'},
                      {'upstream-only.example.com'}, ['||tnc*.zijieapi.com^'])
            with patch.object(b, 'fetch_source', return_value=source):
                report = b.build(output, Path(directory) / 'cache')
            body = (output / 'allowlist.txt').read_bytes()
            blocks, allows, skipped = b.parse(body.decode(), local=True)
            self.assertEqual(allows, b.local_policy()[1])
            self.assertEqual((blocks, skipped), (set(), []))
            self.assertNotIn('upstream-only.example.com', allows)
            self.assertEqual(report['allowlist_sha256'], b.digest(body))
            self.assertEqual(json.loads((output / 'report.json').read_text()), report)
            merged = (output / 'adguard.txt').read_text()
            for rule in b.compile_allowlist(allows):
                self.assertIn(rule, merged)
            self.assertIn('||tnc*.zijieapi.com^', merged)
            self.assertIn('@@||upstream-only.example.com^', merged)

    def test_local_business_policy(self):
        blocks, allows = b.local_policy()
        self.assertIn('dns.weixin.qq.com.cn', allows)
        self.assertIn('cps-api.zve.ccwu.cc', allows)
        self.assertIn('ddd.zve.ccwu.cc', allows)
        self.assertTrue({'tnc0-aliec2.zijieapi.com', 'tnc0-alisc1.zijieapi.com',
                         'tnc3-bjlgy.zijieapi.com'} <= allows)
        self.assertNotIn('zijieapi.com', allows)
        self.assertNotIn('tnc0-bjlgy.zijieapi.com', allows)
        self.assertIn('ixigua.com', blocks)
        self.assertIn('onethingpcs.com', blocks)


if __name__ == '__main__':
    unittest.main()
