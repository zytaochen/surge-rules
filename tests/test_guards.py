import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build
import profile_guard
from validate_rules import domain_match, load_dist, validate


class RuleGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contents = load_dist(ROOT / 'dist')
        cls.contract = json.loads((ROOT / 'quality.json').read_text())

    def test_current_distribution_and_manifest_order(self):
        manifest = json.loads((ROOT / 'sources.json').read_text())
        self.assertEqual([x['name'] for x in manifest['outputs']], self.contract['routing_order'])
        validate(self.contents, self.contract, self.contents)

    def test_cross_list_shadow_is_rejected(self):
        candidate = dict(self.contents)
        candidate['TWMedia'] += '\nDOMAIN-SUFFIX,google.com\n'
        with self.assertRaisesRegex(ValueError, 'mail.google.com'):
            validate(candidate, self.contract, self.contents)

    def test_partial_but_nonempty_upstream_is_rejected(self):
        candidate = dict(self.contents)
        candidate['Direct'] = 'DOMAIN,topcashback.cn\n'
        with self.assertRaisesRegex(ValueError, 'Direct'):
            validate(candidate, self.contract, self.contents)

    def test_relative_drop_and_growth_are_rejected(self):
        for number in [7, 16]:
            contract = {'routing_order': ['A'], 'minimum_counts': {'A': 1},
                        'min_previous_ratio': .8, 'max_previous_ratio': 1.5, 'domain_cases': []}
            text = lambda n: '\n'.join(f'DOMAIN,d{i}.example' for i in range(n))
            with self.assertRaises(ValueError):
                validate({'A': text(number)}, contract, {'A': text(10)})

    def test_no_output_disappears(self):
        candidate = dict(self.contents)
        del candidate['ApplePCC']
        with self.assertRaises(ValueError):
            validate(candidate, self.contract)

    def test_domain_boundaries_and_wildcards(self):
        self.assertTrue(domain_match('DOMAIN-SUFFIX,google.com', 'mail.google.com'))
        self.assertFalse(domain_match('DOMAIN-SUFFIX,google.com', 'notgoogle.com'))
        self.assertTrue(domain_match('DOMAIN-WILDCARD,*mask*.icloud.com', 'mask-h2.icloud.com'))
        self.assertFalse(domain_match('IP-CIDR,1.1.1.1/32,no-resolve', '1.1.1.1'))

    def test_existing_suffix_pruning_preserves_membership(self):
        result, _ = build.deduplicate_and_prune(['DOMAIN,a.example.com', 'DOMAIN-SUFFIX,example.com', 'DOMAIN-SUFFIX,example.com'])
        self.assertEqual(result, ['DOMAIN-SUFFIX,example.com'])

    def test_failed_candidate_never_replaces_published_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dist = root / 'dist'; dist.mkdir()
            original = b'DOMAIN,critical.example\nDOMAIN,second.example\n'
            (dist / 'A.list').write_bytes(original)
            (root / 'source.list').write_text('DOMAIN,other.example\n')
            manifest = {'outputs': [{'name': 'A', 'sources': [{'path': 'source.list'}]}]}
            (root / 'sources.json').write_text(json.dumps(manifest))
            contract = {'routing_order': ['A'], 'minimum_counts': {'A': 1},
                        'min_previous_ratio': .8, 'max_previous_ratio': 1.5,
                        'domain_cases': [{'host': 'critical.example', 'expected': 'A'}]}
            (root / 'quality.json').write_text(json.dumps(contract))
            with patch.multiple(build, ROOT=root, MANIFEST_PATH=root/'sources.json', DIST_DIR=dist):
                with self.assertRaises(ValueError):
                    build.main()
            self.assertEqual((dist / 'A.list').read_bytes(), original)


class ProfileGuard(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'Scripts').mkdir()
        (self.root / 'Scripts/subtitle.js').write_text('example')
        self.text = '''[General]
ipv6 = false
[Proxy]
#!REQUIREMENT "SYSTEM=='macOS'" Tunnel = tailscale, section-name=example
[Tailscale example]
hostname = example-device
interactive-login = true
[Proxy Group]
Google = select, SG, US, hidden=0
AI = select, US, SG
[Rule]
DOMAIN,chatgpt.com,AI
[MITM]
hostname = example.invalid
[SSID Setting]
SSID:Example suspend=true
[Script]
Disney.OpenCC.Playlist = type=http-response,script-path=Scripts/subtitle.js
Disney.OpenCC.Subtitle = type=http-response,script-path=Scripts/subtitle.js
'''
        self.before = self.root / 'before.conf'
        self.before.write_text(self.text)
        self.baseline = profile_guard.snapshot(self.before)

    def check_candidate(self, text, reorder=None):
        candidate = self.root / 'candidate.conf'; candidate.write_text(text)
        profile_guard.check(candidate, self.baseline, self.before, reorder)

    def test_only_allowed_default_reorder(self):
        self.check_candidate(self.text.replace('Google = select, SG, US', 'Google = select, US, SG'), {'Google': 'US'})

    def test_missing_native_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check_candidate(self.text.replace('[Proxy]\n#!REQUIREMENT "SYSTEM==\'macOS\'" Tunnel = tailscale, section-name=example\n', ''))

    def test_changed_device_requirement_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check_candidate(self.text.replace("SYSTEM=='macOS'", "SYSTEM=='iOS'"))

    def test_subtitle_script_modified_or_missing_is_rejected(self):
        for remove in [False, True]:
            asset = self.root / 'Scripts/subtitle.js'
            if remove:
                asset.unlink()
            else:
                asset.write_text('modified')
            with self.assertRaises(ValueError):
                self.check_candidate(self.text)

    def test_other_group_and_membership_changes_rejected(self):
        for candidate in [self.text.replace('AI = select, US, SG', 'AI = select, SG, US'),
                          self.text.replace('Google = select, SG, US', 'Google = select, US, HK')]:
            with self.assertRaises(ValueError):
                self.check_candidate(candidate, {'Google': 'US'})

    def test_duplicate_section_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check_candidate(self.text + '\n[Proxy]\n')


if __name__ == '__main__':
    unittest.main()
