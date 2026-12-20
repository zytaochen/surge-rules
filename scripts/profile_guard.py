#!/usr/bin/env python3
"""Local-only profile invariant guard. Never upload its baseline or profiles.

This guard is an explicit preflight command; it cannot intercept other editors.
Snapshot the known-good profile before editing, then check the candidate.
No network calls, configuration writes, reloads or credential output.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sections(text: str) -> dict[str, list[str]]:
    result = {}
    current = 'preamble'
    for raw in text.splitlines():
        line = raw.strip()
        match = re.fullmatch(r'\[([^\]]+)\]', line)
        if match:
            current = match.group(1)
            if current in result:
                raise ValueError('Duplicate section: ' + current)
            result[current] = []
        elif line and not line.startswith(('# ', '##', ';', '//')):
            result.setdefault(current, []).append(line)
    return result


def section_hash(lines: list[str]) -> str:
    return digest('\n'.join(lines).encode())


def groups(lines: list[str]) -> dict[str, str]:
    result = {}
    for line in lines:
        if line.startswith('#'):
            continue
        if '=' not in line:
            raise ValueError('Malformed proxy group')
        name, value = line.split('=', 1)
        if name.strip() in result:
            raise ValueError('Duplicate proxy group')
        result[name.strip()] = value.strip()
    return result


def fields(value: str) -> list[str]:
    return next(csv.reader([value], skipinitialspace=True))


def allowed_reorder(before: str, after: str, first: str) -> bool:
    a, b = fields(before), fields(after)
    if not a or not b or a[0] != 'select' or b[0] != 'select':
        return False
    options_a = [s for s in a[1:] if '=' not in s]
    options_b = [s for s in b[1:] if '=' not in s]
    params_a = [s for s in a[1:] if '=' in s]
    params_b = [s for s in b[1:] if '=' in s]
    return bool(options_b) and options_b[0] == first and sorted(options_a) == sorted(options_b) and params_a == params_b


def snapshot(profile: Path) -> dict:
    raw = profile.read_bytes()
    sec = sections(raw.decode('utf-8-sig'))
    if not any(re.search(r'=\s*tailscale\s*,', s, re.I) for s in sec.get('Proxy', [])):
        raise ValueError('No native Tailscale policy; refuse to baseline an incomplete profile')
    if not any(k.startswith('Tailscale ') for k in sec):
        raise ValueError('Missing native Tailscale section')
    script_lines = sec.get('Script', [])
    for marker in ['Disney.OpenCC.Playlist', 'Disney.OpenCC.Subtitle']:
        if not any(line.startswith(marker + ' ') or line.startswith(marker + '=') for line in script_lines):
            raise ValueError('Missing required Disney subtitle handler: ' + marker)
    assets = {}
    # Preserve the entire local Scripts tree, including companion dictionaries.
    scripts = profile.parent / 'Scripts'
    if scripts.is_dir():
        for p in sorted(scripts.rglob('*')):
            if p.is_file():
                assets[str(p.relative_to(profile.parent))] = digest(p.read_bytes())
    for line in script_lines:
        match = re.search(r'(?:^|,)\s*script-path\s*=\s*([^,]+)', line)
        if match and not re.match(r'https?://', match.group(1)):
            path = Path(match.group(1).strip().strip('"'))
            actual = path if path.is_absolute() else profile.parent / path
            if not actual.is_file():
                raise ValueError('Local script file is unavailable; baseline aborted')
            assets[str(path)] = digest(actual.read_bytes())
    return {'version': 1, 'profile_sha256': digest(raw),
            'sections': {k: section_hash(v) for k, v in sec.items()},
            'groups': {k: digest(v.encode()) for k, v in groups(sec.get('Proxy Group', [])).items()},
            'assets': assets}


def check(profile: Path, baseline: dict, before: Path | None = None,
          reorder: dict[str, str] | None = None, asset_root: Path | None = None) -> None:
    sec = sections(profile.read_text(encoding='utf-8-sig'))
    errors = []
    if set(sec) != set(baseline['sections']):
        errors.append('Section set changed (missing or added section)')
    for name, fingerprint in baseline['sections'].items():
        if name == 'Proxy Group' and reorder:
            continue
        if section_hash(sec.get(name, [])) != fingerprint:
            errors.append('Protected section changed: ' + name)
    if reorder:
        if before is None or digest(before.read_bytes()) != baseline['profile_sha256']:
            raise ValueError('Original profile does not match baseline')
        old_groups = groups(sections(before.read_text(encoding='utf-8-sig')).get('Proxy Group', []))
        new_groups = groups(sec.get('Proxy Group', []))
        if set(old_groups) != set(new_groups):
            errors.append('Proxy group names changed')
        for name, value in old_groups.items():
            new = new_groups.get(name, '')
            if name in reorder:
                if not allowed_reorder(value, new, reorder[name]):
                    errors.append('Unexpected change in default-order group: ' + name)
            elif value != new:
                errors.append('Protected proxy group changed: ' + name)
    for asset, fingerprint in baseline['assets'].items():
        p = Path(asset)
        p = p if p.is_absolute() else (asset_root or profile.parent) / p
        if not p.is_file() or digest(p.read_bytes()) != fingerprint:
            errors.append('Protected local script asset changed or missing')
            break
    if errors:
        raise ValueError('\n'.join(errors))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['snapshot', 'check'])
    parser.add_argument('profile', type=Path)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('--before', type=Path)
    parser.add_argument('--asset-root', type=Path)
    parser.add_argument('--reorder', action='append', default=[], metavar='GROUP=FIRST_OPTION')
    args = parser.parse_args()
    try:
        if args.action == 'snapshot':
            data = snapshot(args.profile)
            import os
            os.umask(0o077)
            with args.baseline.open('x') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            print('Local invariant baseline saved; keep it outside GitHub.')
        else:
            check(args.profile, json.loads(args.baseline.read_text()), args.before,
                  dict(item.split('=', 1) for item in args.reorder), args.asset_root)
            print('PASS: protected sections, group membership and local script assets retained.')
    except (ValueError, OSError) as exc:
        # File contents and credentials are never emitted.
        raise SystemExit(str(exc) if isinstance(exc, ValueError) else 'Unable to read/write local guard inputs')


if __name__ == '__main__':
    main()
