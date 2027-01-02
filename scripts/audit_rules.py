"""Domain overlap reports and shared-infrastructure checks, entirely offline."""
from collections import defaultdict
import argparse
import fnmatch
import json
import os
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
        self.patterns_by_pos = defaultdict(list)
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
                    item = (value, None, entry)
                    self.patterns.append(item)
                    self.patterns_by_pos[i].append(item)
                elif kind == 'DOMAIN-WILDCARD':
                    item = (None, re.compile(fnmatch.translate(value)), entry)
                    self.patterns.append(item)
                    self.patterns_by_pos[i].append(item)

    def first(self, host, max_pos=None):
        host = host.lower().rstrip('.')
        if max_pos is None:
            matches = list(self.exact.get(host, ()))
            key = host
            while key:
                matches.extend(self.suffix.get(key, ()))
                key = key.partition('.')[2]
            pattern_iter = self.patterns
        else:
            matches = [e for e in self.exact.get(host, ()) if e[0] < max_pos]
            key = host
            while key:
                matches.extend(e for e in self.suffix.get(key, ()) if e[0] < max_pos)
                key = key.partition('.')[2]
            pattern_iter = (item for pos in range(max_pos) for item in self.patterns_by_pos.get(pos, ()))
        for word, pattern, entry in pattern_iter:
            if (word is not None and word in host) or (pattern and pattern.fullmatch(host)):
                matches.append(entry)
        return min(matches)[2:] if matches else (None, None)


def overlaps(parsed, order):
    index = Index(parsed, order)
    seen = {}
    for pos, name in enumerate(order):
        for rule in parsed[name]:
            kind, _, value = rule.partition(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-WILDCARD'):
                continue
            if rule in seen and seen[rule] != name:
                yield (name, rule, seen[rule], rule, 'duplicate')
            seen.setdefault(rule, name)
            if pos == 0 or kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                continue
            hosts = [value] if kind == 'DOMAIN' else [value, 'probe.' + value]
            for host in hosts:
                winner, via = index.first(host, max_pos=pos)
                if winner and winner != name and via != rule:
                    yield (name, rule, winner, via, host)


def routing_checks(parsed, contract):
    index = Index(parsed, contract['routing_order'])
    cases = list(contract['domain_cases'])
    protected = contract.get('domestic_games', {})
    for root, owner in protected.items():
        cases.extend({'host': host, 'expected': owner} for host in (root, 'probe.' + root))
    violations = []
    for case in cases:
        actual, via = index.first(case['host'])
        if actual != case['expected']:
            violations.append({**case, 'actual': actual, 'via': via})
    for rule in parsed.get('Games', []):
        kind, _, host = rule.partition(',')
        if kind not in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-WILDCARD'):
            continue
        host = host.lower().rstrip('.')
        for root, owner in protected.items():
            if host == root or host.endswith('.' + root):
                violations.append(dict(host=host, expected=owner, actual='Games', via=rule,
                                       reason='forbidden Games entry'))
                break
    return len(cases), violations


def classify(row, index, policy):
    later, rule, first, _, sample = row
    kind, _, value = rule.partition(',')
    if sample == 'duplicate' and kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
        return 'needs_review'
    host = value if sample == 'duplicate' else sample
    winner, _ = index.first(host)
    if winner != first or (sample == 'duplicate' and kind == 'DOMAIN-SUFFIX'
                            and index.first('probe.' + host)[0] != winner):
        return 'needs_review'
    for earlier, shadowed, root in policy.get('intentional', []):
        if (winner, later) == (earlier, shadowed) and (host == root or host.endswith('.' + root)):
            return 'intentional'
    exits = policy.get('assumed_exits', {})
    if exits.get(winner) and exits[winner] == exits.get(later):
        return 'same_assumed_exit'
    return 'needs_review'


def write_report(contents, previous, contract, out):
    from validate_rules import rules
    order = contract['routing_order']

    def read(data):
        return {n: rules(s) for n, s in data.items()}

    parsed = read(contents)
    found = set(overlaps(parsed, order))
    prior_parsed = read(previous) if previous is not None else None
    prior = set(overlaps(prior_parsed, [n for n in order if n in prior_parsed])) if prior_parsed is not None else None
    shared = list(shared_findings(parsed, contract))
    checked, violations = routing_checks(parsed, contract)
    index = Index(parsed, order)
    buckets = {key: [] for key in ('intentional', 'same_assumed_exit', 'needs_review')}
    for pos, row in enumerate(sorted(found)):
        buckets[classify(row, index, contract.get('audit_policy', {}))].append(pos)
    report = {'fields': ['later_list', 'later_rule', 'first_list', 'covering_rule', 'sample_or_duplicate'],
              'checked_hosts': checked, 'routing_violations': violations,
              'overlap_indices': buckets,
              'overlaps': sorted(found), 'new_overlaps': sorted(found-prior) if prior is not None else None,
              'shared_infrastructure': shared}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    summary = (f'{checked} hosts checked, {len(violations)} violations. ' +
               ', '.join(f'{key} = {len(rows)}' for key, rows in buckets.items()))
    print(summary)
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            print(f'### {out.stem} rules audit\n\n{summary}\n', file=stream)
    print('Overlap records:', len(found), 'new:', len(found-prior) if prior is not None else 'baseline',
          'shared rules:', len(shared))
    return report


def main():
    from validate_rules import load_dist
    parser = argparse.ArgumentParser()
    parser.add_argument('--dist', type=Path, default=ROOT/'dist')
    parser.add_argument('--release-dir', type=Path)
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--previous-release-dir', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    contract = json.loads((ROOT/'quality.json').read_text())
    report = write_report(
        load_dist(args.dist, args.release_dir),
        load_dist(args.previous, args.previous_release_dir) if args.previous else None,
        contract,
        args.out,
    )
    if report['routing_violations'] or any(not r['reviewed'] for r in report['shared_infrastructure']):
        raise SystemExit('Routing or shared-service regression, see audit report')


if __name__ == '__main__':
    main()
