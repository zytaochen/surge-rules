import io
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import unittest
from unittest.mock import patch, call
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build
from audit_rules import Index, classify, routing_checks
from validate_rules import load_dist, rules, validate


class GameRoutes(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT/'quality.json').read_text())
        self.protected = self.config['domestic_games']
        self.dist = load_dist(ROOT/'dist')

    def test_filter_and_owners(self):
        keep = ['DOMAIN,not4399.com', 'DOMAIN-SUFFIX,hoyoverse.com', 'DOMAIN,4399.com.example']
        upstream = [r for h in self.protected for r in ('DOMAIN-SUFFIX,' + h, 'DOMAIN,cdn.' + h)]
        self.assertEqual(len(self.protected), 17)
        self.assertEqual(build.filter_domestic_games(upstream + keep, self.protected), keep)
        parsed = {n: rules(s) for n, s in self.dist.items()}
        count, issues = routing_checks(parsed, self.config)
        self.assertEqual(count, len(self.config['domain_cases']) + 34)
        self.assertEqual(issues, [])

    def test_no_regression_even_when_exits_match(self):
        for rule in ['DOMAIN,assets.mihoyo.com', 'DOMAIN-KEYWORD,mihoyo',
                     'DOMAIN-WILDCARD,cdn*.mihoyo.com']:
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, 'mihoyo.com'):
                validate(dict(self.dist, Games=self.dist['Games'] + rule + '\n'), self.config)
        with self.assertRaisesRegex(ValueError, '4399.com'):
            validate(dict(self.dist, Direct=self.dist['Direct'].replace('DOMAIN-SUFFIX,4399.com\n', '')),
                     self.config)

    def test_classifications(self):
        policy = self.config['audit_policy']
        for winner, later, host, tag in [
                ('ChinaMedia', 'Direct', 'biligame.net', 'same_assumed_exit'),
                ('YouTube', 'Google', 'googlevideo.com', 'intentional'),
                ('AI', 'Proxy', 'unreviewed.example', 'needs_review')]:
            rule = 'DOMAIN-SUFFIX,' + host
            index = Index({winner: [rule], later: [rule]}, [winner, later])
            self.assertEqual(classify((later, rule, winner, rule, 'duplicate'), index, policy), tag)


class Downloads(unittest.TestCase):
    url = 'https://example.invalid/rules'

    @patch.dict(os.environ, GITHUB_EVENT_NAME='schedule')
    @patch('build.time.sleep')
    @patch('build.urllib.request.urlopen')
    def test_recovery_and_cache(self, fetch, sleep):
        fetch.side_effect = [TimeoutError(), URLError(socket.gaierror(socket.EAI_AGAIN, 'dns')),
                             HTTPError(self.url, 429, '', {'Retry-After': '20'}, None),
                             HTTPError(self.url, 503, '', {}, None), io.BytesIO(b'ok')]
        cache = {}
        for _ in range(2):
            self.assertEqual(build.fetch_url(self.url, cache), 'ok')
        self.assertEqual(fetch.call_count, 5)
        self.assertEqual(sleep.call_args_list, [call(2), call(5), call(20), call(30)])

    @patch('build.time.sleep')
    def test_bounds(self, sleep):
        for event, limit in [('schedule', 5), ('workflow_dispatch', 3)]:
            with patch.dict(os.environ, GITHUB_EVENT_NAME=event), patch(
                    'build.urllib.request.urlopen', side_effect=ConnectionResetError()) as fetch:
                with self.assertRaises(ConnectionResetError):
                    build.fetch_url(self.url, {})
                self.assertEqual(fetch.call_count, limit)

    @patch('build.time.sleep')
    def test_permanent_failures(self, sleep):
        for response in [HTTPError(self.url, 404, '', {}, None), io.BytesIO(b'  '),
                         HTTPError(self.url, 429, '', {'Retry-After': '120'}, None),
                         URLError(ssl.SSLCertVerificationError())]:
            with patch('build.urllib.request.urlopen', side_effect=[response]) as fetch:
                with self.assertRaises((OSError, RuntimeError)):
                    build.fetch_url(self.url, {})
                self.assertEqual(fetch.call_count, 1)
        sleep.assert_not_called()
