#!/usr/bin/env python3
"""jsonaudit — JSON File Quality Auditor

Schema-free quality analysis of JSON files. Detects structural issues,
data quality problems, and security risks without requiring a schema.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


__version__ = "0.1.0"


# ─── Data ───────────────────────────────────────────────────────────

@dataclass
class Finding:
    severity: str
    rule: str
    title: str
    detail: str
    path: str = ""       # JSON path (e.g., $.users[0].name)
    remediation: str = ""


@dataclass
class FileStats:
    file_path: str
    file_size: int = 0
    encoding: str = "utf-8"
    root_type: str = ""
    max_depth: int = 0
    total_keys: int = 0
    total_values: int = 0
    total_arrays: int = 0
    total_objects: int = 0
    type_distribution: Counter = field(default_factory=Counter)


# ─── Duplicate Key Detection ────────────────────────────────────────

class DuplicateKeyDecoder(json.JSONDecoder):
    """JSON decoder that detects duplicate keys."""

    def __init__(self, *args, **kwargs):
        self.duplicates: list[tuple[str, str]] = []
        super().__init__(*args, object_pairs_hook=self._check_dupes, **kwargs)

    def _check_dupes(self, pairs: list[tuple[str, Any]]) -> dict:
        seen: dict[str, int] = {}
        result = {}
        for key, value in pairs:
            if key in seen:
                seen[key] += 1
                self.duplicates.append((key, f"seen {seen[key]+1}x"))
            else:
                seen[key] = 0
            result[key] = value
        return result


# ─── Analysis ───────────────────────────────────────────────────────

SENSITIVE_KEY_PATTERNS = re.compile(
    r'(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|'
    r'access[_-]?key|private[_-]?key|auth|credential|ssn|'
    r'credit[_-]?card|cvv|social[_-]?security)', re.IGNORECASE
)

DATE_PATTERNS = [
    re.compile(r'^\d{4}-\d{2}-\d{2}$'),                     # YYYY-MM-DD
    re.compile(r'^\d{2}/\d{2}/\d{4}$'),                     # MM/DD/YYYY
    re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}'),          # ISO 8601
    re.compile(r'^\d{2}-\w{3}-\d{4}$'),                      # DD-Mon-YYYY
    re.compile(r'^\w{3} \d{2}, \d{4}$'),                     # Mon DD, YYYY
]


def audit_json(filepath: str) -> tuple[list[Finding], FileStats]:
    """Audit a JSON file for quality issues."""
    findings: list[Finding] = []
    stats = FileStats(file_path=filepath)

    # File-level checks
    if not os.path.isfile(filepath):
        return [Finding("critical", "JA00", f"File not found: {filepath}", "")], stats

    file_size = os.path.getsize(filepath)
    stats.file_size = file_size

    if file_size == 0:
        return [Finding("high", "JA00", "Empty file", "File has zero bytes",
                        remediation="Add valid JSON content.")], stats

    # JA15: Very large file
    if file_size > 100 * 1024 * 1024:  # 100MB
        findings.append(Finding(
            severity="info", rule="JA15",
            title=f"Very large file ({file_size / 1024 / 1024:.1f} MB)",
            detail="Large JSON files may cause memory issues during parsing",
            remediation="Consider streaming JSON (JSON Lines) or a binary format.",
        ))

    # Read and parse
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError as e:
        return [Finding("critical", "JA00", f"Cannot read: {e}", str(e))], stats

    # JA01: Duplicate keys
    try:
        decoder = DuplicateKeyDecoder()
        data = decoder.decode(raw)
        if decoder.duplicates:
            for key, desc in decoder.duplicates[:10]:
                findings.append(Finding(
                    severity="high", rule="JA01",
                    title=f"Duplicate key: '{key}' ({desc})",
                    detail="Duplicate keys cause silent data loss — only the last value is kept",
                    remediation="Remove duplicate keys or rename them to be unique.",
                ))
            if len(decoder.duplicates) > 10:
                findings.append(Finding(
                    severity="high", rule="JA01",
                    title=f"...and {len(decoder.duplicates) - 10} more duplicate keys",
                    detail="", remediation="",
                ))
    except json.JSONDecodeError as e:
        findings.append(Finding(
            severity="critical", rule="JA00",
            title=f"Invalid JSON: {e.msg}",
            detail=f"Line {e.lineno}, column {e.colno}: {e.msg}",
            remediation="Fix JSON syntax errors.",
        ))
        return findings, stats

    # Walk the tree and collect stats + findings
    stats.root_type = type(data).__name__

    _walk_tree(data, "$", 0, stats, findings)

    return findings, stats


def _walk_tree(
    node: Any,
    path: str,
    depth: int,
    stats: FileStats,
    findings: list[Finding],
) -> None:
    """Recursively walk JSON tree collecting stats and findings."""
    stats.max_depth = max(stats.max_depth, depth)

    if isinstance(node, dict):
        stats.total_objects += 1
        stats.total_keys += len(node)

        # JA02: Deep nesting
        if depth > 10:
            if depth == 11:  # Only report once
                findings.append(Finding(
                    severity="medium", rule="JA02",
                    title=f"Deep nesting detected (depth {depth}+)",
                    detail=f"At {path}: nesting exceeds 10 levels",
                    path=path,
                    remediation="Flatten data structure or split into separate files.",
                ))

        # JA06: Empty object
        if len(node) == 0 and depth > 0:
            findings.append(Finding(
                severity="low", rule="JA06",
                title="Empty object",
                detail=f"At {path}: empty object {{}}",
                path=path,
                remediation="Remove empty objects or populate with data.",
            ))

        # JA12: Inconsistent key naming
        if len(node) >= 3:
            _check_key_naming(node, path, findings)

        # JA13: Sensitive data in keys
        for key in node:
            if SENSITIVE_KEY_PATTERNS.search(key):
                val = node[key]
                if isinstance(val, str) and len(val) > 0 and val not in ("", "null", "***", "REDACTED"):
                    # Check if it looks like a real secret (not a placeholder)
                    if len(val) >= 8 and not val.startswith("${") and not val.startswith("{{"):
                        findings.append(Finding(
                            severity="high", rule="JA13",
                            title=f"Possible sensitive data: '{key}'",
                            detail=f"At {path}.{key}: key name suggests sensitive data with a non-empty value",
                            path=f"{path}.{key}",
                            remediation="Remove sensitive values. Use environment variables or a secrets manager.",
                        ))

        # Recurse
        for key, value in node.items():
            _walk_tree(value, f"{path}.{key}", depth + 1, stats, findings)

    elif isinstance(node, list):
        stats.total_arrays += 1

        # JA06: Empty array
        if len(node) == 0 and depth > 0:
            findings.append(Finding(
                severity="low", rule="JA06",
                title="Empty array",
                detail=f"At {path}: empty array []",
                path=path,
                remediation="Remove empty arrays or populate with data.",
            ))

        # JA08: Very large array
        if len(node) > 10_000:
            findings.append(Finding(
                severity="info", rule="JA08",
                title=f"Very large array ({len(node):,} elements)",
                detail=f"At {path}: array has {len(node):,} elements",
                path=path,
                remediation="Consider pagination or streaming for large datasets.",
            ))

        # JA04: Inconsistent types in array
        if len(node) >= 2:
            type_counts = Counter(type(item).__name__ for item in node)
            non_null = {t: c for t, c in type_counts.items() if t != "NoneType"}
            if len(non_null) > 1:
                # Allow int+float mix
                type_set = set(non_null.keys())
                if type_set != {"int", "float"}:
                    desc = ", ".join(f"{t}({c})" for t, c in sorted(non_null.items(), key=lambda x: -x[1]))
                    findings.append(Finding(
                        severity="medium", rule="JA04",
                        title=f"Mixed types in array: {desc}",
                        detail=f"At {path}: array contains multiple types",
                        path=path,
                        remediation="Standardize array elements to a consistent type.",
                    ))

        # JA05: Inconsistent object shapes in array
        if len(node) >= 2:
            obj_items = [item for item in node if isinstance(item, dict)]
            if len(obj_items) >= 2:
                _check_array_shapes(obj_items, path, findings)

        # JA11: Single-element array
        if len(node) == 1 and depth > 1:
            findings.append(Finding(
                severity="info", rule="JA11",
                title="Single-element array",
                detail=f"At {path}: array has exactly 1 element — might be an unwrapped scalar",
                path=path,
                remediation="Consider whether this should be a scalar value instead of an array.",
            ))

        # JA14: Date format inconsistency in string arrays
        if len(node) >= 2:
            _check_date_consistency(node, path, findings)

        # Recurse
        for i, item in enumerate(node[:1000]):  # Cap recursion for huge arrays
            _walk_tree(item, f"{path}[{i}]", depth + 1, stats, findings)

    else:
        # Leaf value
        stats.total_values += 1
        stats.type_distribution[type(node).__name__] += 1

        # JA03: Very large string
        if isinstance(node, str) and len(node) > 100_000:
            findings.append(Finding(
                severity="medium", rule="JA03",
                title=f"Very large string value ({len(node):,} chars)",
                detail=f"At {path}: string exceeds 100K characters — possible blob data",
                path=path,
                remediation="Store large blobs as separate files or use base64 encoding with a size limit.",
            ))

        # JA07: Null values
        if node is None and depth > 0:
            # Only track for reporting — don't flag individually (too noisy)
            stats.type_distribution["null"] += 1

        # JA10: Numeric precision
        if isinstance(node, float):
            if abs(node) > 2**53:
                findings.append(Finding(
                    severity="medium", rule="JA10",
                    title=f"Large float may lose precision: {node}",
                    detail=f"At {path}: float exceeds safe integer range (2^53)",
                    path=path,
                    remediation="Use string representation for very large numbers.",
                ))
        elif isinstance(node, int):
            if abs(node) > 2**53:
                findings.append(Finding(
                    severity="low", rule="JA10",
                    title=f"Large integer: {node}",
                    detail=f"At {path}: integer exceeds JavaScript safe integer range (2^53)",
                    path=path,
                    remediation="Use string representation if JSON will be parsed by JavaScript.",
                ))


def _check_key_naming(obj: dict, path: str, findings: list[Finding]) -> None:
    """JA12: Check for inconsistent key naming conventions."""
    camel = 0
    snake = 0
    kebab = 0

    for key in obj:
        if "_" in key and key.islower():
            snake += 1
        elif "-" in key and key.islower():
            kebab += 1
        elif any(c.isupper() for c in key[1:]) and "_" not in key and "-" not in key:
            camel += 1

    styles = []
    if camel > 0:
        styles.append(f"camelCase({camel})")
    if snake > 0:
        styles.append(f"snake_case({snake})")
    if kebab > 0:
        styles.append(f"kebab-case({kebab})")

    if len(styles) > 1:
        findings.append(Finding(
            severity="low", rule="JA12",
            title=f"Mixed key naming: {', '.join(styles)}",
            detail=f"At {path}: keys use {len(styles)} different naming conventions",
            path=path,
            remediation="Standardize to one naming convention (camelCase or snake_case).",
        ))


def _check_array_shapes(objects: list[dict], path: str, findings: list[Finding]) -> None:
    """JA05: Check if objects in array have consistent shapes."""
    all_keys = set()
    for obj in objects:
        all_keys.update(obj.keys())

    # Check how many objects have all the keys
    missing_counts: Counter = Counter()
    for key in all_keys:
        missing = sum(1 for obj in objects if key not in obj)
        if 0 < missing < len(objects):  # Some have it, some don't
            missing_counts[key] = missing

    if missing_counts:
        worst = missing_counts.most_common(5)
        desc = ", ".join(f"'{k}' missing in {c}/{len(objects)}" for k, c in worst)
        findings.append(Finding(
            severity="medium", rule="JA05",
            title=f"Inconsistent object shapes in array",
            detail=f"At {path}: {desc}",
            path=path,
            remediation="Ensure all objects in the array have the same keys (use null for missing values).",
        ))


def _check_date_consistency(items: list, path: str, findings: list[Finding]) -> None:
    """JA14: Check for inconsistent date formats in string arrays."""
    date_formats: dict[str, int] = {}

    for item in items[:100]:  # Sample
        if not isinstance(item, str):
            continue
        for i, pattern in enumerate(DATE_PATTERNS):
            if pattern.match(item):
                fmt_name = ["YYYY-MM-DD", "MM/DD/YYYY", "ISO 8601", "DD-Mon-YYYY", "Mon DD, YYYY"][i]
                date_formats[fmt_name] = date_formats.get(fmt_name, 0) + 1
                break

    if len(date_formats) > 1:
        desc = ", ".join(f"{fmt}({cnt})" for fmt, cnt in date_formats.items())
        findings.append(Finding(
            severity="medium", rule="JA14",
            title=f"Mixed date formats: {desc}",
            detail=f"At {path}: array contains dates in {len(date_formats)} different formats",
            path=path,
            remediation="Standardize to ISO 8601 (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS).",
        ))


# ─── Null Rate Check (post-walk) ────────────────────────────────────

def check_null_rate(stats: FileStats, findings: list[Finding]) -> None:
    """JA07: Report high null rate."""
    null_count = stats.type_distribution.get("null", 0) + stats.type_distribution.get("NoneType", 0)
    total = stats.total_values
    if total > 0:
        null_pct = null_count / total * 100
        if null_pct > 30:
            findings.append(Finding(
                severity="medium" if null_pct > 50 else "low",
                rule="JA07",
                title=f"High null rate: {null_pct:.1f}% ({null_count}/{total} values)",
                detail="Many null values may indicate incomplete data",
                remediation="Review data source. Consider omitting null fields or using default values.",
            ))


# ─── Scoring ────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}


def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A", score
    elif score <= 5:
        return "B", score
    elif score <= 15:
        return "C", score
    elif score <= 30:
        return "D", score
    else:
        return "F", score


# ─── Output ─────────────────────────────────────────────────────────

SC = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
GC = {"A": "\033[92m", "B": "\033[93m", "C": "\033[33m", "D": "\033[91m", "F": "\033[91m"}
RESET = "\033[0m"
BOLD = "\033[1m"


def format_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def format_text(findings: list[Finding], stats: FileStats, no_color: bool = False) -> str:
    sc = {k: "" for k in SC} if no_color else SC
    gc = {k: "" for k in GC} if no_color else GC
    reset = "" if no_color else RESET
    bold = "" if no_color else BOLD

    lines = [f"{bold}jsonaudit v{__version__} — JSON File Quality Auditor{reset}", ""]

    lines.append(f"{bold}FILE INFO{reset}")
    lines.append(f"  Path:     {stats.file_path}")
    lines.append(f"  Size:     {format_size(stats.file_size)}")
    lines.append(f"  Root:     {stats.root_type}")
    lines.append(f"  Depth:    {stats.max_depth}")
    lines.append(f"  Keys:     {stats.total_keys:,}")
    lines.append(f"  Values:   {stats.total_values:,}")
    lines.append(f"  Objects:  {stats.total_objects:,}")
    lines.append(f"  Arrays:   {stats.total_arrays:,}")
    if stats.type_distribution:
        td = ", ".join(f"{t}({c})" for t, c in stats.type_distribution.most_common())
        lines.append(f"  Types:    {td}")
    lines.append("")

    grade, score = calculate_grade(findings)
    by_sev = Counter(f.severity for f in findings)

    lines.append(f"{bold}QUALITY{reset}")
    lines.append(f"  Findings: {len(findings)}")
    lines.append(f"  Grade:    {gc.get(grade, '')}{grade}{reset} (risk score: {score})")
    parts = [f"{sc.get(s, '')}{by_sev[s]} {s}{reset}" for s in ["critical", "high", "medium", "low", "info"] if s in by_sev]
    if parts:
        lines.append(f"  Breakdown: {', '.join(parts)}")
    lines.append("")

    if not findings:
        lines.append(f"  {gc['A']}✅ Clean JSON!{reset}")
        lines.append("")
        return "\n".join(lines)

    lines.append(f"{bold}FINDINGS{reset}")
    for f in sorted(findings, key=lambda x: (list(SEVERITY_WEIGHTS.keys()).index(x.severity),)):
        color = sc.get(f.severity, "")
        loc = f" @ {f.path}" if f.path else ""
        lines.append(f"  {color}[{f.severity.upper():>8}]{reset} [{f.rule}] {f.title}{loc}")
        if f.detail and f.detail != f.title:
            lines.append(f"             {f.detail}")
        if f.remediation:
            lines.append(f"             → {f.remediation}")
    lines.append("")

    return "\n".join(lines)


def format_json_output(findings: list[Finding], stats: FileStats) -> str:
    grade, score = calculate_grade(findings)
    return json.dumps({
        "version": __version__,
        "file": stats.file_path,
        "file_size": stats.file_size,
        "root_type": stats.root_type,
        "max_depth": stats.max_depth,
        "total_keys": stats.total_keys,
        "total_values": stats.total_values,
        "total_objects": stats.total_objects,
        "total_arrays": stats.total_arrays,
        "type_distribution": dict(stats.type_distribution),
        "grade": grade,
        "risk_score": score,
        "total_findings": len(findings),
        "findings": [
            {"severity": f.severity, "rule": f.rule, "title": f.title,
             "detail": f.detail, "path": f.path, "remediation": f.remediation}
            for f in findings
        ],
    }, indent=2)


# ─── Main ───────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="jsonaudit",
        description="JSON file quality auditor. Schema-free structural and data quality analysis.",
        epilog="Examples:\n"
               "  jsonaudit data.json           # Audit a JSON file\n"
               "  jsonaudit --json config.json   # JSON output\n"
               "  jsonaudit --ci --threshold B .  # CI mode, check all JSONs\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="+", help="JSON files or directories")
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--ci", action="store_true")
    parser.add_argument("--threshold", default="C")
    parser.add_argument("--min-severity", default="info",
                        choices=["critical", "high", "medium", "low", "info"])
    parser.add_argument("--ignore-rules", default="")
    parser.add_argument("-v", "--version", action="version", version=f"jsonaudit {__version__}")

    args = parser.parse_args()
    no_color = args.no_color or not sys.stdout.isatty()

    files = []
    for p in args.paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, fns in os.walk(p):
                dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git", "node_modules", ".venv"}]
                for fn in fns:
                    if fn.lower().endswith(".json"):
                        files.append(os.path.join(root, fn))

    if not files:
        print("No JSON files found.", file=sys.stderr)
        return 1

    worst_grade = "A"
    grades_order = ["A", "B", "C", "D", "F"]

    for filepath in files:
        findings, stats = audit_json(filepath)
        check_null_rate(stats, findings)

        sev_order = ["critical", "high", "medium", "low", "info"]
        min_idx = sev_order.index(args.min_severity)
        findings = [f for f in findings if sev_order.index(f.severity) <= min_idx]

        if args.ignore_rules:
            ignore = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
            findings = [f for f in findings if f.rule not in ignore]

        if args.json_output:
            print(format_json_output(findings, stats))
        else:
            print(format_text(findings, stats, no_color=no_color))

        grade, _ = calculate_grade(findings)
        if grades_order.index(grade) > grades_order.index(worst_grade):
            worst_grade = grade

    if args.ci:
        if grades_order.index(worst_grade) > grades_order.index(args.threshold):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
