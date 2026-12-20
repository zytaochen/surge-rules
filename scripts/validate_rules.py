#!/usr/bin/env python3
"""Offline publication gates, not a replacement for Surge's full rule engine."""
from __future__ import annotations

import argparse
import fnmatch
import json
from pathlib import Path
from audit_rules import shared_findings

ROOT = Path(__file__).resolve().parent.parent


def rules(text: str) -> list[str]:
    return [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith(('#', '//', ';'))]


def domain_match(rule: str, host: str) -> bool:
    """Only the four domain predicates; no DNS, IP, process or URL simulation."""
    parts = rule.split(',', 2)
    if len(parts) < 2:
        return False
    kind, value = parts[:2]
    host, value = host.lower().rstrip('.'), value.lower().rstrip('.')
    if kind == 'DOMAIN':
        return host == value
    if kind == 'DOMAIN-SUFFIX':
        return host == value or host.endswith('.' + value)
    if kind == 'DOMAIN-KEYWORD':
        return value in host
    if kind == 'DOMAIN-WILDCARD':
        return fnmatch.fnmatchcase(host, value)
    return False


def validate(contents: dict[str, str], contract: dict, previous: dict[str, str] | None = None) -> dict:
    order = contract['routing_order']
    errors = []
    if set(contents) != set(order) or len(order) != len(set(order)):
        raise ValueError('Output names/order differ from the reviewed contract')
    parsed = {name: rules(text) for name, text in contents.items()}
    counts = {name: len(items) for name, items in parsed.items()}
    for finding in shared_findings(parsed, contract):
        if not finding['reviewed']:
            errors.append(f"{finding['list']}: shared infrastructure rule {finding['rule']}")
    for name, items in parsed.items():
        minimum = contract['minimum_counts'][name]
        if len(items) < minimum:
            errors.append(f'{name}: {len(items)} rules below minimum {minimum}')
        if len(items) != len(set(items)):
            errors.append(f'{name}: duplicate rules survived the build')
        if any(',' not in s or s.startswith(('<', '{', '[')) for s in items):
            errors.append(f'{name}: malformed rule or non-rule response')
        if previous is not None and name in previous:
            old = len(rules(previous[name]))
            if old and len(items) < old * contract['min_previous_ratio']:
                errors.append(f'{name}: count fell from {old} to {len(items)}')
            if old and len(items) > old * contract['max_previous_ratio']:
                errors.append(f'{name}: count grew from {old} to {len(items)}')
    for case in contract['domain_cases']:
        winner = next((name for name in order if any(domain_match(rule, case['host']) for rule in parsed[name])), None)
        if winner != case['expected']:
            errors.append(f"{case['host']}: expected {case['expected']}, got {winner}")
    if errors:
        raise ValueError('\n'.join(errors))
    return {'counts': counts, 'domain_cases_passed': len(contract['domain_cases'])}


def load_dist(path: Path) -> dict[str, str]:
    return {p.stem: p.read_text(encoding='utf-8-sig') for p in path.glob('*.list')}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dist', type=Path, default=ROOT / 'dist')
    parser.add_argument('--previous', type=Path)
    args = parser.parse_args()
    result = validate(load_dist(args.dist), json.loads((ROOT / 'quality.json').read_text()),
                      load_dist(args.previous) if args.previous else None)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
