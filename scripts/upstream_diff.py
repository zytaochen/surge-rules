"""Produce a review-only upstream comparison from two read-only checkouts."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re

from audit_rules import Index, ROOT
from validate_rules import load_dist, rules

TOPICS = {
    'category-ai-!cn': 'AI', 'google': 'Google', 'youtube': 'YouTube',
    'apple-intelligence': 'ApplePCC', 'netflix': 'Netflix', 'disney': 'Disney',
    'catchplay': 'TWMedia', 'kktv': 'TWMedia', 'hbo': 'TWMedia',
    'bahamut': 'TWMedia', 'tvb': 'HKMedia', 'github': 'Proxy',
    'steam': 'Games', 'nintendo': 'Games', 'epicgames': 'Games',
}
LOYAL = ('proxy', 'direct', 'google', 'apple', 'icloud', 'gfw')
DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z0-9-]{2,63}$')


def domains(root, topic, seen):
    if topic in seen:
        return
    if not re.fullmatch(r'[a-z0-9_!-]+', topic):
        raise ValueError('Unexpected include name')
    seen.add(topic)
    path = root / topic
    if path.is_symlink() or not path.is_file():
        raise ValueError('Missing or unsafe category ' + topic)
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        tokens = line.partition('#')[0].lower().split()
        if not tokens or set(tokens[1:]) & {'@ads', '@telemetry'}:
            continue
        value = tokens[0]
        if value.startswith('include:'):
            if len(tokens) == 1:
                yield from domains(root, value[8:], seen)
            continue
        kind = 'DOMAIN' if value.startswith('full:') else 'DOMAIN-SUFFIX'
        host = value.removeprefix('full:').removeprefix('domain:')
        if DOMAIN.fullmatch(host):
            yield kind, host, topic


def loyal_tags(root):
    tags = defaultdict(set)
    for name in LOYAL:
        path = root / (name + '.txt')
        if path.is_symlink() or not path.is_file():
            raise ValueError('Missing or unsafe ruleset ' + name)
        count = 0
        for line in rules(path.read_text(encoding='utf-8-sig')):
            parts = line.split(',')
            if len(parts) >= 2 and parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
                host = parts[1].lower()
                if DOMAIN.fullmatch(host):
                    tags[host].add(name)
                    count += 1
        if not count:
            raise ValueError('No domains in ' + name)
    return tags


def compare(index, data, loyal):
    candidates = defaultdict(set)
    for topic, target in TOPICS.items():
        for kind, host, source in domains(data, topic, set()):
            # Included categories can have a more specific policy than their parent.
            owner = TOPICS.get(source, target)
            if source in ('google-deepmind', 'google-play', 'googlefcm'):
                owner = 'Google'
            elif source == 'github-copilot':
                owner = 'AI'
            candidates[kind, host].add(owner)
    # General direct/proxy lists supply independent labels, not 100k blind suggestions.
    for host, labels in loyal.items():
        if labels & {'google', 'apple', 'icloud', 'gfw'}:
            candidates['REFERENCE', host].add('review')
    rows = {}
    for (kind, host), targets in sorted(candidates.items()):
        winner, via = index.first(host)
        if winner in targets and len(targets) == 1:
            continue
        if kind == 'REFERENCE' and winner is not None:
            continue
        rows[kind + ',' + host] = {'topics': sorted(targets), 'current': winner,
                                   'via': via, 'loyalsoldier': sorted(loyal.get(host, ()))}
    return rows


def delta(current, old):
    return {'baseline': old is None,
            'added': [] if old is None else sorted(current.keys() - old.keys()),
            'changed': [] if old is None else sorted(k for k in current.keys() & old.keys()
                                                     if current[k] != old[k]),
            'resolved_or_removed': [] if old is None else sorted(old.keys() - current.keys()),
            'candidates': current}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--v2fly', required=True, type=Path)
    parser.add_argument('--loyal', required=True, type=Path)
    parser.add_argument('--state', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    order = json.loads((ROOT/'quality.json').read_text())['routing_order']
    index = Index({k: rules(v) for k,v in load_dist(ROOT/'dist').items()}, order)
    current = compare(index, args.v2fly/'data', loyal_tags(args.loyal/'ruleset'))
    old = json.loads(args.state.read_text()) if args.state.exists() else None
    report = delta(current, old)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    args.state.parent.mkdir(parents=True, exist_ok=True)
    args.state.write_text(json.dumps(current, sort_keys=True))
    print('Review only. Baseline:', report['baseline'], 'candidates:', len(current),
          'added:', len(report['added']), 'changed:', len(report['changed']),
          'resolved/removed:', len(report['resolved_or_removed']))


if __name__ == '__main__':
    main()
