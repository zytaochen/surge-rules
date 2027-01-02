import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import build
from audit_rules import Index, overlaps, shared_findings
from upstream_diff import domains, delta
from validate_rules import load_dist, rules, validate


class Audit(unittest.TestCase):
    def test_partial_and_full_overlaps(self):
        parsed = {'A': ['DOMAIN,partial.test', 'DOMAIN-SUFFIX,parent.example',
                        'DOMAIN-KEYWORD,needle', 'DOMAIN-WILDCARD,*.cdn.example'],
                  'B': ['DOMAIN-SUFFIX,partial.test', 'DOMAIN,sub.parent.example',
                        'DOMAIN,myneedle.net', 'DOMAIN,a.cdn.example',
                        'DOMAIN-SUFFIX,parent.example', 'DOMAIN,notparent.example']}
        found = list(overlaps(parsed, list(parsed)))
        self.assertEqual({row[-1] for row in found},
                         {'duplicate', 'sub.parent.example', 'myneedle.net', 'a.cdn.example', 'partial.test'})

    def test_shared_roots_block_but_service_hosts_pass(self):
        group = ['DOMAIN-SUFFIX,eu-west-1.amazonaws.com', 'DOMAIN-WILDCARD,*.cloudfront.net',
                 'DOMAIN-KEYWORD,cloudflare', 'DOMAIN-SUFFIX,execute-api.us-east-1.amazonaws.com',
                 'DOMAIN-SUFFIX,cdn.example.cloudfront.net', 'DOMAIN,one.us-west-2.amazonaws.com',
                 'DOMAIN-WILDCARD,apiproxy-website-nlb-prod-*.amazonaws.com']
        data = {'Netflix': group, 'Proxy': ['DOMAIN-SUFFIX,amazonaws.com']}
        self.assertEqual([row['rule'] for row in shared_findings(data, {})], group[:4])

    def test_regression_in_different_media_list_is_blocked(self):
        candidate = load_dist(ROOT/'dist')
        candidate['UKMedia'] += '\nDOMAIN-SUFFIX,cloudflare.com\n'
        with self.assertRaisesRegex(ValueError, 'shared infrastructure'):
            validate(candidate, json.loads((ROOT/'quality.json').read_text()))

    def test_rebuild_preserves_specific_children_and_deduplicates_ai(self):
        manifest = json.loads((ROOT/'sources.json').read_text())
        selected = [x for x in manifest['outputs'] if x['name'] in ('AI','Netflix')]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/'sources.json').write_text(json.dumps({'outputs': selected}))
            (p/'quality.json').write_text(json.dumps({'routing_order': ['AI','Netflix'],
                'minimum_counts': {'AI':4,'Netflix':2}, 'domain_cases': []}))
            raw = {'AI':'DOMAIN-SUFFIX,v0.dev\nDOMAIN-SUFFIX,bolt.new\nDOMAIN-SUFFIX,lovable.app\n',
                   'Netflix':'DOMAIN-SUFFIX,onetrust.com\nDOMAIN-SUFFIX,us-west-2.amazonaws.com\n'
                             'DOMAIN-SUFFIX,service.us-west-2.amazonaws.com\n'}
            cache = {s['url']:raw[item['name']] for item in selected for s in item['sources'] if 'url' in s}
            with patch.multiple(build, ROOT=p, MANIFEST_PATH=p/'sources.json', DIST_DIR=p/'dist'), \
                 patch.object(build,'prefetch_all_urls',return_value=cache):
                (p/'custom').mkdir()
                for f in ('ai_extra.list','netflix_extra.list'):
                    (p/'custom'/f).write_bytes((ROOT/'custom'/f).read_bytes())
                build.main()
            result = load_dist(p/'dist')
            self.assertEqual(set(rules(result['AI'])), {
                'DOMAIN-SUFFIX,' + host for host in ('v0.dev', 'v0.app', 'lovable.dev', 'bolt.new', 'gamma.app')
            })
            self.assertEqual(len(rules(result['Netflix'])),2)
            self.assertIn('DOMAIN-SUFFIX,service.us-west-2.amazonaws.com', rules(result['Netflix']))

    def test_source_filtering_and_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'a').write_text('include:b\nfull:x.example\nregexp:.*\ntrack.test @ads\n')
            (root/'b').write_text('include:a\nignored.test @telemetry\nok.example # note\n')
            self.assertEqual(list(domains(root,'a',set())), [('DOMAIN-SUFFIX','ok.example','b'),
                                                          ('DOMAIN','x.example','a')])
            with self.assertRaises(ValueError):
                list(domains(root,'../bad',set()))

    def test_first_snapshot_and_daily_delta(self):
        self.assertEqual(delta({'a':1},None)['added'],[])
        report = delta({'a':1, 'b':2, 'c':3}, {'a':1, 'b':5, 'd':4})
        self.assertEqual(report['added'],['c'])
        self.assertEqual(report['changed'],['b'])
        self.assertEqual(report['resolved_or_removed'],['d'])

    def test_proposed_routes_and_negative_controls(self):
        config = json.loads((ROOT/'quality.json').read_text())
        index = Index({n:rules(s) for n,s in load_dist(ROOT/'dist').items()},config['routing_order'])
        for case in config['domain_cases']:
            self.assertEqual(index.first(case['host'])[0],case['expected'],case['host'])
        for host in ['example.lovable.app','notv0.dev','example.onetrust.com','other.us-west-2.amazonaws.com']:
            self.assertNotIn(index.first(host)[0],['AI','Netflix'])
        for host in ['mobile-data.onetrust.io', 'okx.com', 'msedge.net', 'ttnet-dig.feishu.cn', 'feishu.cn', 'juejin.cn', 'www.juejin.cn',
                     'hornet.com', 'api.hornet.com', 'gethornet.com', 'jackd.com', 'api.jackd.com', 'perrystreet.com',
                     'gotinder.com', 'api.gotinder.com', 'images-ssl.gotinder.com', 'grindr.mobi',
                     'p6.d.meituan.net', 'appsec-mobile.meituan.com', 'httpdns.meituan.com', 'catfront.dianping.com',
                     'dreport.meituan.net', 'fengkongcloud.com', 'amdc.alipay.com', 'chat1.jd.com']:
            self.assertNotIn(index.first(host)[0], ('RejectDrop', 'Reject', 'RejectExtra'), host)

    def test_domainset_build_allowlist_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/'custom').mkdir()
            (p/'custom/ads.list').write_text('DOMAIN-SUFFIX,doubleclick.net\nDOMAIN,sub.doubleclick.net\n')
            (p/'custom/allow.list').write_text('DOMAIN-SUFFIX,onetrust.com\nDOMAIN-SUFFIX,onetrust.io\n')
            manifest = {'outputs': [{
                'name': 'Reject',
                'format': 'domainset',
                'publish': 'release',
                'exclude_paths': ['custom/allow.list'],
                'sources': [
                    {'path': 'custom/ads.list'},
                    {'url': 'https://example.invalid/reject.conf', 'format': 'domainset'},
                ],
            }]}
            contract = {
                'domainset_outputs': ['Reject'],
                'release_outputs': ['Reject'],
                'routing_order': ['Reject'],
                'minimum_counts': {'Reject': 2},
                'min_previous_ratio': 0.8,
                'max_previous_ratio': 1.5,
                'domain_cases': [{'host': 'googleads.g.doubleclick.net', 'expected': 'Reject'}],
            }
            (p/'sources.json').write_text(json.dumps(manifest))
            (p/'quality.json').write_text(json.dumps(contract))
            upstream = '.onetrust.com\n.mobile-data.onetrust.io\n.applovin.com\ntracker.example\n'
            cache = {'https://example.invalid/reject.conf': upstream}
            with patch.multiple(build, ROOT=p, MANIFEST_PATH=p/'sources.json', DIST_DIR=p/'dist'), \
                 patch.object(build, 'prefetch_all_urls', return_value=cache):
                build.main()
            out_file = p/'release-assets/Reject.domainset'
            self.assertTrue(out_file.is_file())
            self.assertFalse((p/'dist/Reject.domainset').exists())
            text = out_file.read_text()
            self.assertIn('# Format: domainset', text)
            self.assertNotIn('onetrust', text)
            self.assertEqual(set(rules(text)), {
                'DOMAIN-SUFFIX,applovin.com',
                'DOMAIN-SUFFIX,doubleclick.net',
                'DOMAIN,tracker.example',
            })
            bad = {'Reject': '# Format: domainset\n<html>blocked</html>\n'}
            with self.assertRaisesRegex(ValueError, 'malformed domainset'):
                validate(bad, contract)
