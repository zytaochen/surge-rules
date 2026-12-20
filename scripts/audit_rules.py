"""Domain overlap reports and shared-infrastructure checks, entirely offline."""
from collections import defaultdict
import argparse
import fnmatch
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SHARED = ('cloudflare.com cloudflare.net cloudfront.net amazonaws.com azureedge.net '
          'windows.net azurefd.net fastly.net fastly-edge.com akamaihd.net akamaized.net '
          'edgesuite.net edgekey.net workers.dev pages.dev onetrust.com storage.googleapis.com').split()
AWS = re.compile(r'(?:(?:execute-api|s3(?:\.dualstack)?|elb|s3-website)\.)?'
                 r'[a-z]{2}(?:-gov)?-[a-z]+-\d+\.amazonaws\.com(?:\.cn)?$')


def shared_findings(parsed, contract):
    exceptions = contract.get('shared_exceptions', {})
    for name, lines in parsed.items():
        if name == 'Proxy':
            continue
        for rule in lines:
            kind, _, value = rule.partition(',')
            value = value.lower().rstrip('.')
            if kind not in ('DOMAIN-SUFFIX', 'DOMAIN-WILDCARD', 'DOMAIN-KEYWORD'):
                continue
            root = value.lstrip('*.') if kind == 'DOMAIN-WILDCARD' else value
            broad = root in SHARED or AWS.fullmatch(root)
            if kind == 'DOMAIN-KEYWORD':
                broad = broad or any(value in h for h in SHARED)
            if kind == 'DOMAIN-WILDCARD':
                broad = broad or any(fnmatch.fnmatchcase('probe.' + h, value) for h in SHARED)
            if broad:
                yield {'list': name, 'rule': rule, 'reviewed': rule in exceptions.get(name, [])}


class Index:
    def __init__(self, parsed, order):
        self.exact = defaultdict(list)
        self.suffix = defaultdict(list)
        self.patterns = []
        for i, name in enumerate(order):
            for j, rule in enumerate(parsed[name]):
                kind, _, value = rule.partition(',')
                value = value.lower().rstrip('.')
                entry = (i, j, name, rule)
                if kind == 'DOMAIN':
                    self.exact[value].append(entry)
                elif kind == 'DOMAIN-SUFFIX':
                    self.suffix[value].append(entry)
                elif kind == 'DOMAIN-KEYWORD':
                    self.patterns.append((value, None, entry))
                elif kind == 'DOMAIN-WILDCARD':
                    self.patterns.append((None, re.compile(fnmatch.translate(value)), entry))

    def first(self, host):
        host = host.lower().rstrip('.')
        matches = list(self.exact.get(host, ()))
        key = host
        while key:
            matches.extend(self.suffix.get(key, ()))
            key = key.partition('.')[2]
        for word, pattern, entry in self.patterns:
            if (word is not None and word in host) or (pattern and pattern.fullmatch(host)):
                matches.append(entry)
        return min(matches)[2:] if matches else (None, None)


def overlaps(parsed, order):
    index = Index(parsed, order)
    seen = {}
    for name in order:
        for rule in parsed[name]:
            kind, _, value = rule.partition(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-WILDCARD'):
                continue
            if rule in seen and seen[rule] != name:
                yield (name, rule, seen[rule], rule, 'duplicate')
            seen.setdefault(rule, name)
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                continue
            hosts = [value] if kind == 'DOMAIN' else [value, 'probe.' + value]
            for host in hosts:
                winner, via = index.first(host)
                if winner and winner != name and via != rule:
                    yield (name, rule, winner, via, host)


def main():
    from validate_rules import load_dist, rules
    parser = argparse.ArgumentParser()
    parser.add_argument('--dist', type=Path, default=ROOT/'dist')
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    contract = json.loads((ROOT/'quality.json').read_text())
    order = contract['routing_order']

    def read(path):
        return {n: rules(s) for n, s in load_dist(path).items()}

    parsed = read(args.dist)
    found = set(overlaps(parsed, order))
    prior = set(overlaps(read(args.previous), order)) if args.previous else None
    shared = list(shared_findings(parsed, contract))
    report = {'fields': ['later_list', 'later_rule', 'first_list', 'covering_rule', 'sample_or_duplicate'],
              'overlaps': sorted(found), 'new_overlaps': sorted(found-prior) if prior is not None else None,
              'shared_infrastructure': shared}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print('Overlap records:', len(found), 'new:', len(found-prior) if prior is not None else 'baseline',
          'shared rules:', len(shared))
    if any(not row['reviewed'] for row in shared):
        raise SystemExit('Unexpected shared service scope')


if __name__ == '__main__':
    main()
