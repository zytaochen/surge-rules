#!/usr/bin/env python3
"""Offline publication gates, not a replacement for Surge's full rule engine."""
from __future__ import annotations

import argparse
import fnmatch
import json
from pathlib import Path
import re
from audit_rules import routing_checks, shared_findings

ROOT = Path(__file__).resolve().parent.parent
DOMAINSET_RE = re.compile(r'^\.?[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$')


def is_domainset_text(text: str) -> bool:
    for line in text.splitlines()[:20]:
        s = line.strip()
        if not s:
            continue
        if s.lower() == '# format: domainset':
            return True
        if not s.startswith(('#', '//', ';')):
            break
    return False


def raw_rules(text: str) -> list[str]:
    return [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith(('#', '//', ';'))]


def rules(text: str, fmt: str | None = None) -> list[str]:
    items = raw_rules(text)
    use_domainset = (fmt == 'domainset') if fmt is not None else is_domainset_text(text)
    if not use_domainset:
        return items
    converted = []
    for item in items:
        low = item.lower()
        if low.startswith('.'):
            converted.append('DOMAIN-SUFFIX,' + low.lstrip('.'))
        else:
            converted.append('DOMAIN,' + low)
    return converted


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
    domainset_outputs = set(contract.get('domainset_outputs', []))
    raw_parsed = {name: raw_rules(text) for name, text in contents.items()}
    parsed = {
        name: rules(text, fmt='domainset' if name in domainset_outputs else 'ruleset')
        for name, text in contents.items()
    }
    counts = {name: len(items) for name, items in parsed.items()}
    for finding in shared_findings(parsed, contract):
        if not finding['reviewed']:
            errors.append(f"{finding['list']}: shared infrastructure rule {finding['rule']}")
    for name, items in parsed.items():
        raw_items = raw_parsed[name]
        minimum = contract['minimum_counts'][name]
        if len(items) < minimum:
            errors.append(f'{name}: {len(items)} rules below minimum {minimum}')
        if len(items) != len(set(items)):
            errors.append(f'{name}: duplicate rules survived the build')
        if name in domainset_outputs:
            if any(not DOMAINSET_RE.fullmatch(s.lower()) for s in raw_items):
                errors.append(f'{name}: malformed domainset entry or non-rule response')
        else:
            if any(',' not in s or s.startswith(('<', '{', '[')) for s in raw_items):
                errors.append(f'{name}: malformed rule or non-rule response')
        if previous is not None and name in previous:
            prev_fmt = 'domainset' if name in domainset_outputs else 'ruleset'
            old = len(rules(previous[name], fmt=prev_fmt))
            if old and len(items) < old * contract['min_previous_ratio']:
                errors.append(f'{name}: count fell from {old} to {len(items)}')
            if old and len(items) > old * contract['max_previous_ratio']:
                errors.append(f'{name}: count grew from {old} to {len(items)}')
    checked, violations = routing_checks(parsed, contract)
    for case in violations:
        errors.append(f"{case['host']}: expected {case['expected']}, got {case['actual']}")
    if errors:
        raise ValueError('\n'.join(errors))
    return {'counts': counts, 'domain_cases_passed': checked}


def load_dist(path: Path, release_dir: Path | None = None) -> dict[str, str]:
    loaded: dict[str, str] = {}
    dirs = [path]
    if release_dir is not None:
        if release_dir.is_dir() and release_dir.resolve() != path.resolve():
            dirs.append(release_dir)
    elif path.resolve() == (ROOT / 'dist').resolve():
        default_release = ROOT / 'release-assets'
        if default_release.is_dir():
            dirs.append(default_release)
    for directory in dirs:
        for pattern in ('*.list', '*.domainset'):
            for p in sorted(directory.glob(pattern)):
                if p.stem in loaded:
                    raise ValueError(f'Duplicate dist output stem: {p.stem}')
                loaded[p.stem] = p.read_text(encoding='utf-8-sig')
    return loaded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dist', type=Path, default=ROOT / 'dist')
    parser.add_argument('--release-dir', type=Path)
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--previous-release-dir', type=Path)
    args = parser.parse_args()
    result = validate(
        load_dist(args.dist, args.release_dir),
        json.loads((ROOT / 'quality.json').read_text()),
        load_dist(args.previous, args.previous_release_dir) if args.previous else None,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
