#!/usr/bin/env python3
"""Aggregate and deduplicate Surge rulesets defined in sources.json into dist/*.list and dist/*.domainset."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import errno
from http.client import IncompleteRead
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from validate_rules import load_dist, validate

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "sources.json"
DIST_DIR = ROOT / "dist"

SUPPORTED_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "USER-AGENT",
    "URL-REGEX",
    "PROCESS-NAME",
    "DEST-PORT",
    "SRC-IP",
    "PROTOCOL",
    "AND",
    "OR",
    "NOT",
}

LOWERCASE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "SRC-IP",
    "DEST-PORT",
    "PROTOCOL",
}

IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}

USER_AGENT = "surge-rules-builder/1.0 (+https://github.com)"


def transient(err: Exception) -> bool:
    if isinstance(err, urllib.error.HTTPError):
        return err.code in {408, 429, 500, 502, 503, 504}
    cause = err.reason if isinstance(err, urllib.error.URLError) else err
    if isinstance(cause, socket.gaierror):
        return cause.errno == socket.EAI_AGAIN
    return isinstance(cause, (TimeoutError, ConnectionError, IncompleteRead)) or (
        isinstance(cause, OSError) and cause.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT})


def fetch_url(url: str, cache: dict[str, str]) -> str:
    if url in cache:
        return cache[url]
    delays = (2, 5, 15, 30) if os.getenv("GITHUB_EVENT_NAME") == "schedule" else (2, 5)
    for attempt in range(len(delays) + 1):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise urllib.error.HTTPError(url, status, "Unexpected response", resp.headers, None)
                text = resp.read().decode("utf-8-sig")
                if not text.strip():
                    raise RuntimeError("Empty response body")
                cache[url] = text
                return text
        except (OSError, IncompleteRead) as err:
            if not transient(err) or attempt == len(delays):
                raise
            delay = delays[attempt]
            if isinstance(err, urllib.error.HTTPError):
                hint = (err.headers or {}).get("Retry-After")
                if hint is not None:
                    if not hint.isdigit() or int(hint) > 60:
                        raise
                    delay = max(delay, int(hint))
            print(f"Temporary download failure ({type(err).__name__}), retry {attempt+1}/{len(delays)} in {delay}s", file=sys.stderr)
            time.sleep(delay)


def normalize_rule(raw_line: str, fmt: str) -> str | None:
    line = raw_line.strip()
    if not line or line.startswith(("#", "//", ";")):
        return None
    # Strip inline comments if present outside URL-REGEX
    if fmt == "domainset":
        token = line.split()[0].strip().lower()
        if not token or token.startswith(("#", "//", ";")):
            return None
        if token.startswith("."):
            domain = token.lstrip(".")
            return f"DOMAIN-SUFFIX,{domain}" if domain else None
        return f"DOMAIN,{token}"

    # Logical rules (AND/OR/NOT) are kept verbatim after trimming
    head = line.split(",", 1)[0].strip().upper()
    if head in {"AND", "OR", "NOT"}:
        return line

    if head not in SUPPORTED_TYPES:
        return None

    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 2 or not parts[1]:
        return None

    rule_type = head
    value = parts[1].lower() if rule_type in LOWERCASE_TYPES else parts[1]

    if rule_type in IP_TYPES:
        return f"{rule_type},{value},no-resolve"
    return f"{rule_type},{value}"


def parse_rules(text: str, fmt: str = "ruleset") -> list[str]:
    result: list[str] = []
    for line in text.splitlines():
        normalized = normalize_rule(line, fmt)
        if normalized:
            result.append(normalized)
    return result


def is_subsumed_by_suffix(domain: str, suffixes: set[str], allow_self: bool) -> bool:
    if allow_self and domain in suffixes:
        return True
    idx = domain.find(".")
    while idx != -1:
        parent = domain[idx + 1 :]
        if parent in suffixes:
            return True
        idx = domain.find(".", idx + 1)
    return False


def deduplicate_and_prune(rules: list[str]) -> tuple[list[str], int]:
    # Step 1: exact dedup preserving order
    unique: list[str] = []
    seen: set[str] = set()
    for r in rules:
        if r not in seen:
            seen.add(r)
            unique.append(r)

    # Step 2: prune redundant DOMAIN / DOMAIN-SUFFIX covered by a broader DOMAIN-SUFFIX in the same list
    suffixes = {
        r.split(",", 1)[1]
        for r in unique
        if r.startswith("DOMAIN-SUFFIX,")
    }
    pruned: list[str] = []
    for r in unique:
        if r.startswith("DOMAIN,"):
            domain = r.split(",", 1)[1]
            if is_subsumed_by_suffix(domain, suffixes, allow_self=True):
                continue
        elif r.startswith("DOMAIN-SUFFIX,"):
            domain = r.split(",", 1)[1]
            if is_subsumed_by_suffix(domain, suffixes, allow_self=False):
                continue
        pruned.append(r)

    removed = len(rules) - len(pruned)
    return pruned, removed


def filter_exclusions(
    rules: list[str],
    exclude_rules_raw: list[str] | None = None,
    exclude_paths: list[str] | None = None,
    exclude_urls: list[str] | None = None,
    cache: dict[str, str] | None = None,
) -> list[str]:
    if not (exclude_rules_raw or exclude_paths or exclude_urls):
        return rules
    excluded_rules: set[str] = set()
    excluded_suffixes: set[str] = set()

    def register(er: str | None) -> None:
        if er:
            excluded_rules.add(er)
            if er.startswith("DOMAIN-SUFFIX,"):
                excluded_suffixes.add(er.split(",", 1)[1])

    for er_raw in exclude_rules_raw or []:
        register(normalize_rule(er_raw, fmt="ruleset"))
    for ex_path in exclude_paths or []:
        text = (ROOT / ex_path).read_text(encoding="utf-8-sig")
        for er in parse_rules(text, fmt="ruleset"):
            register(er)
    for ex_url in exclude_urls or []:
        ex_rules = parse_rules(fetch_url(ex_url, cache if cache is not None else {}), fmt="ruleset")
        for er in ex_rules:
            register(er)

    filtered: list[str] = []
    for r in rules:
        if r in excluded_rules:
            continue
        if r.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")):
            d = r.split(",", 1)[1]
            if is_subsumed_by_suffix(d, excluded_suffixes, allow_self=True):
                continue
        filtered.append(r)
    return filtered


def format_domainset(rules: list[str]) -> list[str]:
    tokens: list[str] = []
    for r in rules:
        kind, _, value = r.partition(",")
        if kind == "DOMAIN-SUFFIX":
            tokens.append("." + value)
        elif kind == "DOMAIN":
            tokens.append(value)
        else:
            raise RuntimeError(f"Unsupported rule type for domainset output: {r}")
    tokens.sort(key=lambda t: (t.lstrip("."), 0 if t.startswith(".") else 1))
    return tokens


def load_source(spec: dict, cache: dict[str, str]) -> list[str]:
    fmt = spec.get("format", "ruleset")
    if "path" in spec:
        file_path = ROOT / spec["path"]
        text = file_path.read_text(encoding="utf-8-sig")
    elif "url" in spec:
        text = fetch_url(spec["url"], cache)
    else:
        raise ValueError(f"Invalid source spec: {spec}")

    rules = parse_rules(text, fmt=fmt)
    if spec.get("strip_ip"):
        rules = [r for r in rules if r.split(",", 1)[0] not in IP_TYPES]
    if not rules:
        label = spec.get("path") or spec.get("url")
        if spec.get("allow_empty") or re.search(r"^#\s*Size:\s*0\s*$", text, re.MULTILINE):
            return []
        raise RuntimeError(f"Source produced 0 valid rules: {label}")

    return filter_exclusions(
        rules,
        exclude_rules_raw=spec.get("exclude_rules"),
        exclude_paths=spec.get("exclude_paths"),
        exclude_urls=spec.get("exclude_urls"),
        cache=cache,
    )


def prefetch_all_urls(outputs: list[dict]) -> dict[str, str]:
    urls: list[str] = []
    seen: set[str] = set()
    for item in outputs:
        for u in item.get("exclude_urls") or []:
            if u and u not in seen:
                seen.add(u)
                urls.append(u)
        for src in item["sources"]:
            for u in [src.get("url"), *(src.get("exclude_urls") or [])]:
                if u and u not in seen:
                    seen.add(u)
                    urls.append(u)

    cache: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        future_map = {pool.submit(fetch_url, u, {}): u for u in urls}
        for fut in as_completed(future_map):
            u = future_map[fut]
            cache[u] = fut.result()
    return cache


def filter_domestic_games(rows: list[str], protected: dict) -> list[str]:
    suffixes = set(protected)
    return [r for r in rows if not (
        r.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")) and
        is_subsumed_by_suffix(r.split(",", 1)[1].lower().rstrip("."), suffixes, True)
    )]


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    outputs = manifest.get("outputs", [])
    if not outputs:
        print("No outputs configured in sources.json", file=sys.stderr)
        return 1

    contract = json.loads((ROOT / "quality.json").read_text(encoding="utf-8"))
    cache = prefetch_all_urls(outputs)
    staged: dict[Path, str] = {}
    summary: list[tuple[str, int, int]] = []

    release_dir = ROOT / "release-assets"
    for item in outputs:
        name = item["name"]
        desc = item.get("description", "")
        out_fmt = item.get("format", "ruleset")
        publish = item.get("publish", "git")
        if publish not in {"git", "release"}:
            raise ValueError(f"Unsupported publish target for {name}: {publish}")
        raw_rules: list[str] = []
        source_labels: list[str] = []
        for src in item["sources"]:
            source_labels.append(src.get("path") or src.get("url"))
            raw_rules.extend(load_source(src, cache))

        if name == "Games":
            raw_rules = filter_domestic_games(raw_rules, contract.get("domestic_games", {}))
        raw_rules = filter_exclusions(
            raw_rules,
            exclude_rules_raw=item.get("exclude_rules"),
            exclude_paths=item.get("exclude_paths"),
            exclude_urls=item.get("exclude_urls"),
            cache=cache,
        )
        # For shared infrastructure only drop the listed roots, keeping specific children.
        excluded = set(item.get("exclude_exact", []))
        final_rules, removed = deduplicate_and_prune([r for r in raw_rules if r not in excluded])
        if not final_rules:
            raise RuntimeError(f"Output {name} ended up empty")

        target_dir = release_dir if publish == "release" else DIST_DIR
        if out_fmt == "domainset":
            body_lines = format_domainset(final_rules)
            out_path = target_dir / f"{name}.domainset"
            format_header = ["# Format: domainset"]
        elif out_fmt == "ruleset":
            body_lines = final_rules
            out_path = target_dir / f"{name}.list"
            format_header = []
        else:
            raise ValueError(f"Unsupported output format for {name}: {out_fmt}")

        header_lines = [
            f"# {name} - {desc}",
            *format_header,
            f"# Rules: {len(body_lines)} (deduplicated/pruned: {removed})",
            "# Sources:",
            *[f"#   - {s}" for s in source_labels],
            *[f"#   - exclude: {p}" for p in item.get("exclude_paths") or []],
            "",
        ]
        content = "\n".join(header_lines + body_lines) + "\n"
        staged[out_path] = content
        summary.append((f"{target_dir.name}/{out_path.name}", len(body_lines), removed))

    # Gate the complete candidate before touching the last published files.
    if [item["name"] for item in outputs] != contract["routing_order"]:
        raise RuntimeError("sources.json order differs from reviewed quality.json")
    candidate = {path.stem: content for path, content in staged.items()}
    prev_release = Path(os.environ["PREVIOUS_RELEASE_DIR"]) if os.getenv("PREVIOUS_RELEASE_DIR") else release_dir
    previous = load_dist(DIST_DIR, prev_release if prev_release.is_dir() else None)
    if os.getenv("CANDIDATE_AUDIT"):
        from audit_rules import write_report
        write_report(candidate, previous or None, contract, Path(os.environ["CANDIDATE_AUDIT"]))
    validate(candidate, contract, previous)

    # Only write to disk once ALL upstream fetches and validations succeed
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    expected_git = {p for p in staged if p.parent == DIST_DIR}
    expected_release = {p for p in staged if p.parent == release_dir}
    if expected_release:
        release_dir.mkdir(parents=True, exist_ok=True)
    for pattern in ("*.list", "*.domainset"):
        for old_file in DIST_DIR.glob(pattern):
            if old_file not in expected_git:
                old_file.unlink()
        if release_dir.is_dir():
            for old_file in release_dir.glob(pattern):
                if old_file not in expected_release:
                    old_file.unlink()

    for path, content in staged.items():
        path.write_text(content, encoding="utf-8")

    total_rules = sum(c for _, c, _ in summary)
    total_removed = sum(r for _, _, r in summary)
    print(f"Built {len(summary)} rulesets ({total_rules} total rules, {total_removed} duplicates/redundant pruned):")
    for filename, count, removed in summary:
        print(f"  - {filename}: {count} rules (-{removed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
