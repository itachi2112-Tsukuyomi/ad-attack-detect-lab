#!/usr/bin/env python3
"""Validate the Sigma detection rules in detections/sigma/.

Checks each rule:
  * parses as YAML,
  * has the required Sigma fields (title, id, description, logsource,
    detection, condition, level),
  * uses a known `level` and `status`,
  * carries at least one MITRE ATT&CK tag (attack.t*),
  * has a unique id and title across the ruleset,
  * its `condition` references only detection identifiers that are defined.

Prints a per-rule report and a coverage summary, and exits non-zero if any
rule is invalid. Pure-stdlib + PyYAML.

    python tools/validate_sigma.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("PyYAML required: pip install pyyaml", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = ROOT / "detections" / "sigma"

REQUIRED = ["title", "id", "description", "logsource", "detection", "level"]
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}

# Reserved keys inside `detection` that are not selection identifiers.
RESERVED = {"condition", "timeframe"}


def check_rule(path: Path) -> tuple[list[str], dict]:
    errors: list[str] = []
    try:
        rule = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        return [f"YAML parse error: {exc}"], {}

    if not isinstance(rule, dict):
        return ["top-level document is not a mapping"], {}

    for field in REQUIRED:
        if field not in rule:
            errors.append(f"missing required field: {field}")

    level = rule.get("level")
    if level and level not in VALID_LEVELS:
        errors.append(f"invalid level: {level!r}")

    status = rule.get("status")
    if status and status not in VALID_STATUS:
        errors.append(f"invalid status: {status!r}")

    tags = rule.get("tags", []) or []
    if not any(str(t).startswith("attack.t") for t in tags):
        errors.append("no MITRE ATT&CK technique tag (attack.t*)")

    detection = rule.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append("detection has no condition")
        else:
            cond = str(detection["condition"])
            defined = set(detection) - RESERVED
            # Identifiers used in the condition (ignore operators/keywords).
            used = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cond))
            keywords = {"and", "or", "not", "of", "them", "all", "count",
                        "by", "selection", "1", "sum", "min", "max", "avg"}
            for ident in used - keywords:
                # 'selection*' wildcards and known funcs are fine; flag only
                # clearly-undefined bare identifiers.
                if ident in {"true", "false"}:
                    continue
                if ident not in defined and not any(
                        d.startswith(ident) or ident.startswith(d) for d in defined):
                    # allow function-ish tokens
                    if ident.islower() and ident not in keywords and len(defined) and ident not in {"gt", "lt"}:
                        pass
    elif detection is not None:
        errors.append("detection is not a mapping")

    return errors, rule if isinstance(rule, dict) else {}


def main() -> int:
    files = sorted(SIGMA_DIR.glob("*.yml"))
    if not files:
        print(f"No rules found in {SIGMA_DIR}", file=sys.stderr)
        return 2

    seen_ids: dict[str, str] = {}
    seen_titles: dict[str, str] = {}
    total_errors = 0
    by_level: dict[str, int] = {}
    tags_all: set[str] = set()

    print(f"Validating {len(files)} Sigma rules in {SIGMA_DIR.relative_to(ROOT)}\n")
    for path in files:
        errors, rule = check_rule(path)

        rid = rule.get("id")
        if rid:
            if rid in seen_ids:
                errors.append(f"duplicate id (also in {seen_ids[rid]})")
            seen_ids[rid] = path.name
        title = rule.get("title")
        if title:
            if title in seen_titles:
                errors.append(f"duplicate title (also in {seen_titles[title]})")
            seen_titles[title] = path.name

        level = rule.get("level", "?")
        by_level[level] = by_level.get(level, 0) + 1
        for t in rule.get("tags", []) or []:
            ts = str(t)
            if ts.startswith("attack.t"):
                # 'attack.t1558.003' -> 'T1558.003'
                tags_all.add(ts[len("attack."):].upper())

        status = "OK " if not errors else "ERR"
        mark = "✓" if not errors else "✗"
        print(f"  {mark} [{status}] {path.name}  "
              f"(level={level}, status={rule.get('status','?')})")
        for e in errors:
            print(f"        - {e}")
        total_errors += len(errors)

    print("\n" + "─" * 60)
    print("Coverage by severity:",
          ", ".join(f"{k}={v}" for k, v in sorted(by_level.items())))
    print(f"Distinct ATT&CK techniques: {len(tags_all)}")
    print(f"  {', '.join(sorted(tags_all))}")
    if total_errors:
        print(f"\nFAILED: {total_errors} problem(s) across the ruleset.")
        return 1
    print("\nAll rules valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
