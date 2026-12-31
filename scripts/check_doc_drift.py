#!/usr/bin/env python3
"""Check spec/DEFAULTS.md and docs/reference-config.md against Go source truth.

The checker parses Go configuration structs, raw defaults, and implementation
constants from the fudgedr source tree, then compares them with the markdown
tables in docs/reference-config.md and the sibling spec repository's
DEFAULTS.md. Drift fails closed with actionable row/field diffs.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = SCRIPT_DIR.parent

NS_PER_MS = 1_000_000
NS_PER_SECOND = 1_000_000_000
NS_PER_MINUTE = 60 * NS_PER_SECOND
NS_PER_HOUR = 60 * NS_PER_MINUTE
NS_PER_DAY = 24 * NS_PER_HOUR

TIME_CONSTANTS = {
    "time.Nanosecond": 1,
    "time.Microsecond": 1_000,
    "time.Millisecond": NS_PER_MS,
    "time.Second": NS_PER_SECOND,
    "time.Minute": NS_PER_MINUTE,
    "time.Hour": NS_PER_HOUR,
}

DURATION_TOKEN_RE = re.compile(r"\d+(?:\.\d+)?(?:ms|[dhms])(?:\d+(?:\.\d+)?(?:ms|[dhms]))*")
DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)(ms|[dhms])")
BARE_INT_RE = re.compile(r"(?<![\w.])(\d+)(?![\w.])")

SECTION_STRUCTS = {
    "project": "ProjectConfig",
    "retention": "RetentionConfig",
    "s3": "S3Config",
    "signing": "SigningConfig",
    "lease": "LeaseConfig",
    "validation": "ValidationConfig",
    "restic": "ResticConfig",
    "metrics": "MetricsConfig",
    "deadlines": "DeadlinesConfig",
    "healthchecks": "HealthchecksConfig",
    "hosts": "HostConfig",
    "drill": "DrillConfig",
    "quiesce": "QuiesceConfig",
    "compose": "ComposeConfig",
    "drivers": "DriverConfig",
}


@dataclass
class GoTruth:
    constants: dict[str, set[object]] = field(default_factory=dict)
    structs: dict[str, dict[str, str]] = field(default_factory=dict)
    raw_defaults: dict[str, dict[str, str]] = field(default_factory=dict)
    raw_top_fields: dict[str, str] = field(default_factory=dict)
    sources: list[tuple[str, str]] = field(default_factory=list)

    def constant(self, name: str) -> object | None:
        values = self.constants.get(name)
        if not values or len(values) != 1:
            return None
        return next(iter(values))

    def source_text(self, prefix: str) -> str:
        return "\n".join(text for rel, text in self.sources if rel.startswith(prefix))


def _go_expr_value(expr: str, constants: dict[str, object]) -> object | None:
    expr = expr.strip().rstrip(";").strip()
    if not expr:
        return None
    if expr[0] in {'"', "'", "`"}:
        try:
            value = ast.literal_eval(expr)
        except (ValueError, SyntaxError):
            return None
        return value if isinstance(value, str) else None
    for name, value in TIME_CONSTANTS.items():
        expr = re.sub(rf"\b{re.escape(name)}\b", str(value), expr)
    for _ in range(20):
        replaced = re.sub(
            r"\b[A-Za-z_]\w*\b",
            lambda match: str(constants[match.group(0)]) if match.group(0) in constants else match.group(0),
            expr,
        )
        if replaced == expr:
            break
        expr = replaced
    if re.search(r"[A-Za-z_]", expr):
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def evaluate(node: ast.AST) -> object:
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = evaluate(node.operand)
            return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.BinOp):
            left = evaluate(node.left)
            right = evaluate(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.LShift):
                return left << right
            if isinstance(node.op, ast.RShift):
                return left >> right
            if isinstance(node.op, (ast.Div, ast.FloorDiv)):
                return left // right
            if isinstance(node.op, ast.Mod):
                return left % right
        raise ValueError("unsupported expression")

    try:
        value = evaluate(tree)
    except (ValueError, ZeroDivisionError):
        return None
    return value if isinstance(value, int) else None


def _parse_constants(sources: list[tuple[str, str]]) -> dict[str, set[object]]:
    assignments: list[tuple[str, str]] = []
    for _rel, text in sources:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
                continue
            match = re.match(r"^(?:const\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$", stripped)
            if not match:
                continue
            name, expr = match.groups()
            if name == "_" or expr.startswith("="):
                continue
            expr = expr.split("//", 1)[0].strip()
            if expr:
                assignments.append((name, expr))
    resolved: dict[str, set[object]] = {}
    for _ in range(12):
        unique = {name: next(iter(values)) for name, values in resolved.items() if len(values) == 1}
        progress = False
        for name, expr in assignments:
            value = _go_expr_value(expr, unique)
            if value is None:
                continue
            values = resolved.setdefault(name, set())
            if value not in values:
                values.add(value)
                progress = True
        if not progress:
            break
    return resolved


def _function_body(text: str, name: str) -> str | None:
    match = re.search(rf"func\s+{re.escape(name)}\s*\([^)]*\)[^{{]*\{{", text)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    in_string = None
    escaped = False
    index = start
    while index < len(text):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\" and in_string != "`":
                escaped = True
            elif char == in_string:
                in_string = None
        else:
            if char in {'"', "'", "`"}:
                in_string = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return text[start + 1:index]
        index += 1
    return None


def _parse_raw_defaults(sources: list[tuple[str, str]]) -> dict[str, dict[str, str]]:
    config_text = "\n".join(text for rel, text in sources if rel.startswith("internal/config/"))
    defaults: dict[str, dict[str, str]] = {}

    def set_default(section: str, key: str, value: str) -> None:
        defaults.setdefault(section, {})[key] = value

    body = _function_body(config_text, "applyRawDefaults") or ""
    for table, key, value in re.findall(r'(\w+)\["([a-z_]+)"\]\s*=\s*"([^"]+)"', body):
        if table in {"quiesce", "validation", "lease", "deadlines", "drill"}:
            set_default(table, key, value)
    for key, value in re.findall(r'"([a-z_]+)"\s*:\s*"([^"]+)"', body):
        if key in {"offline_every", "live_every", "grace"}:
            set_default("drill", key, value)

    deadline_body = _function_body(config_text, "applyDeadlineRawDefaults") or ""
    for key, value in re.findall(r'"([a-z_]+)"\s*:\s*"([^"]+)"', deadline_body):
        set_default("deadlines", key, value)

    drill_body = _function_body(config_text, "applyDrillDefaults") or ""
    for key, value in re.findall(r'drill\.(\w+)\s*=\s*"([^"]+)"', drill_body):
        set_default("drill", key, value)
    return defaults


def _parse_structs(sources: list[tuple[str, str]]) -> dict[str, dict[str, str]]:
    structs: dict[str, dict[str, str]] = {}
    config_text = "\n".join(text for rel, text in sources if rel.startswith("internal/config/"))
    for match in re.finditer(r"type\s+(\w+)\s+struct\s*\{(.*?)\n\}", config_text, re.S):
        name, body = match.groups()
        fields: dict[str, str] = {}
        for field_match in re.finditer(r"(\w+)\s+([\[\]\w*.]+)\s+`toml:\"([^\"]+)\"`", body):
            _field_name, go_type, tag = field_match.groups()
            fields[tag] = go_type
        if fields:
            structs[name] = fields
    return structs


def _parse_raw_top_fields(sources: list[tuple[str, str]]) -> dict[str, str]:
    raw_text = "\n".join(text for rel, text in sources if rel.endswith("internal/config/raw.go"))
    fields: dict[str, str] = {}
    for name in re.findall(r'"(replace_[a-z_]+)"\s*:', raw_text):
        fields[name] = "bool"
    for name, kind in re.findall(r'"(replace_[a-z_]+)"\s*:\s*(kind\w+)', raw_text):
        fields[name] = {
            "kindString": "string",
            "kindInt": "integer",
            "kindBool": "bool",
            "kindStringList": "string[]",
        }.get(kind, kind)
    return fields


def load_go_truth(repo_root: Path) -> GoTruth:
    sources: list[tuple[str, str]] = []
    for path in sorted((repo_root / "internal").rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        rel = path.relative_to(repo_root).as_posix()
        try:
            sources.append((rel, path.read_text(encoding="utf-8")))
        except OSError:
            continue
    return GoTruth(
        constants=_parse_constants(sources),
        structs=_parse_structs(sources),
        raw_defaults=_parse_raw_defaults(sources),
        raw_top_fields=_parse_raw_top_fields(sources),
        sources=sources,
    )


def parse_duration_token(token: str) -> int | None:
    token = token.strip()
    if not token:
        return None
    position = 0
    total = 0.0
    for match in DURATION_PART_RE.finditer(token):
        if match.start() != position:
            return None
        amount = float(match.group(1))
        unit = match.group(2)
        multiplier = {
            "ms": NS_PER_MS,
            "s": NS_PER_SECOND,
            "m": NS_PER_MINUTE,
            "h": NS_PER_HOUR,
            "d": NS_PER_DAY,
        }[unit]
        total += amount * multiplier
        position = match.end()
    if position != len(token):
        return None
    return int(round(total))


def duration_tokens(text: str) -> list[int]:
    values = []
    for match in DURATION_TOKEN_RE.finditer(text):
        parsed = parse_duration_token(match.group(0))
        if parsed is not None:
            values.append(parsed)
    return values


def quantity_values(text: str) -> list[int]:
    values: list[int] = []
    multipliers = {"b": 1, "byte": 1, "bytes": 1, "kib": 1024, "mib": 1024 * 1024, "gib": 1024 * 1024 * 1024}
    for match in re.finditer(r"(\d+(?:\.\d+)?)\s*(KiB|MiB|GiB|bytes?|B)\b", text, re.I):
        values.append(int(float(match.group(1)) * multipliers[match.group(2).lower()]))
    for match in BARE_INT_RE.finditer(text):
        values.append(int(match.group(1)))
    return values


def _split_table_row(line: str) -> list[str]:
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\|"):
        inner = inner[:-1]
    cells = re.split(r"(?<!\\)\|", inner)
    return [cell.strip().replace("\\|", "|") for cell in cells]


def parse_markdown_tables(text: str) -> list[tuple[str, list[str], list[dict[str, str]]]]:
    tables = []
    lines = text.splitlines()
    heading = ""
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if line.startswith("#"):
            heading = line
            index += 1
            continue
        if not line.startswith("|"):
            index += 1
            continue
        block = []
        while index < len(lines) and lines[index].strip().startswith("|"):
            block.append(lines[index].strip())
            index += 1
        if len(block) < 2:
            continue
        headers = _split_table_row(block[0])
        rows = []
        for row_line in block[2:]:
            cells = _split_table_row(row_line)
            if len(cells) < len(headers):
                cells.extend([""] * (len(headers) - len(cells)))
            rows.append(dict(zip(headers, cells[:len(headers)])))
        tables.append((heading, headers, rows))
    return tables


def _normalize_cell(value: str) -> str:
    return value.replace("`", "").strip()


def _section_from_heading(heading: str) -> str | None:
    if "Top-level fields" in heading:
        return "top-level"
    match = re.search(r"`\[([a-z0-9_]+)(?:\.<name>)?\]`", heading)
    return match.group(1) if match else None


def _expected_doc_type(go_type: str) -> str:
    return {
        "string": "string",
        "int": "integer",
        "bool": "bool",
        "[]string": "string[]",
    }.get(go_type, go_type)


def _doc_type_matches(doc_type: str, go_type: str) -> bool:
    normalized = doc_type.strip().lower()
    if normalized == "duration" or normalized == "cadence":
        normalized = "string"
    elif normalized in {"int", "integer"}:
        normalized = "integer"
    elif normalized in {"bool", "boolean"}:
        normalized = "bool"
    return normalized == _expected_doc_type(go_type)


def _field_names(row: dict[str, str]) -> list[str]:
    raw = row.get("Field", "")
    names = re.findall(r"`([^`]+)`", raw)
    if not names:
        names = [item.strip() for item in raw.split(",") if item.strip()]
    return [name.strip() for name in names if name.strip()]


def check_reference_config(doc_text: str, truth: GoTruth) -> list[str]:
    problems: list[str] = []
    tables = parse_markdown_tables(doc_text)
    section_fields: dict[str, set[str]] = {}
    section_rows: dict[str, list[dict[str, str]]] = {}
    for heading, headers, rows in tables:
        section = _section_from_heading(heading)
        if section is None or "Field" not in headers:
            continue
        section_rows.setdefault(section, []).extend(rows)
        for row in rows:
            section_fields.setdefault(section, set()).update(_field_names(row))

    config_fields = truth.structs.get("Config")
    if not config_fields:
        problems.append("Go source: could not parse config.Config struct tags")
        return problems
    scalar_config_fields = {
        tag: go_type for tag, go_type in config_fields.items() if tag not in SECTION_STRUCTS
    }
    expected_top = set(scalar_config_fields) | set(truth.raw_top_fields)
    expected_sections: dict[str, dict[str, str]] = {
        "top-level": {**scalar_config_fields, **truth.raw_top_fields},
    }
    for section, struct_name in SECTION_STRUCTS.items():
        fields = truth.structs.get(struct_name)
        if not fields:
            problems.append(f"Go source: could not parse config.{struct_name} struct tags")
            continue
        expected_sections[section] = fields

    if "top-level" not in section_fields:
        problems.append("docs/reference-config.md: missing Top-level fields table")
    for section, expected_fields in expected_sections.items():
        documented = section_fields.get(section)
        if documented is None:
            problems.append(f"docs/reference-config.md: missing field table for [{section}]")
            continue
        missing = sorted(set(expected_fields) - documented)
        extra = sorted(documented - set(expected_fields))
        if missing or extra:
            details = []
            if missing:
                details.append("missing " + ", ".join(missing))
            if extra:
                details.append("undocumented " + ", ".join(extra))
            problems.append(
                f"docs/reference-config.md [{section}]: Go struct fields differ ({'; '.join(details)})"
            )

    # Type column checks where the table documents a Type column.
    for heading, headers, rows in tables:
        section = _section_from_heading(heading)
        if section not in expected_sections or "Type" not in headers:
            continue
        expected_types = expected_sections[section]
        for row in rows:
            doc_type = row.get("Type", "")
            for field_name in _field_names(row):
                go_type = expected_types.get(field_name)
                if go_type is None:
                    continue
                if not _doc_type_matches(doc_type, go_type):
                    problems.append(
                        f"docs/reference-config.md [{section}].{field_name}: documented type {doc_type!r} "
                        f"does not match Go type {go_type!r}"
                    )

    # Default column checks for static defaults that Go applies.
    expected_defaults: dict[tuple[str, str], object] = {}
    for section, values in truth.raw_defaults.items():
        for key, value in values.items():
            parsed_duration = parse_duration_token(value)
            expected_defaults[(section, key)] = parsed_duration if parsed_duration is not None else value
    expected_defaults.update({
        ("retention", "keep_failed_days"): "0",
        ("validation", "dump_parse"): "false",
        ("restic", "limit_upload"): "0",
        ("restic", "limit_download"): "0",
        ("drill", "install_docker"): "false",
        ("drill", "live_target"): "false",
    })
    provision_text = truth.source_text("internal/provision/")
    grace_match = re.search(r"backupGrace\s*:?=\s*([^\n;]+)", provision_text)
    if grace_match:
        grace_value = _go_expr_value(grace_match.group(1).strip(), {})
        if isinstance(grace_value, int):
            expected_defaults[("healthchecks", "grace")] = grace_value
    else:
        problems.append("Go source: could not locate healthchecks backupGrace default in internal/provision")

    for (section, field_name), expected in sorted(expected_defaults.items()):
        rows = section_rows.get(section, [])
        row = next((item for item in rows if field_name in _field_names(item)), None)
        if row is None or "Default" not in row:
            continue
        actual_cell = _normalize_cell(row.get("Default", ""))
        if isinstance(expected, int):
            tokens = duration_tokens(actual_cell)
            if tokens != [expected]:
                problems.append(
                    f"docs/reference-config.md [{section}].{field_name}: documented default "
                    f"{actual_cell!r} does not match Go default ({len(tokens)} duration token(s) parsed, "
                    f"expected one matching {expected}ns)"
                )
        else:
            if actual_cell.lower() != str(expected).lower():
                problems.append(
                    f"docs/reference-config.md [{section}].{field_name}: documented default "
                    f"{actual_cell!r} does not match Go default {expected!r}"
                )
    return problems


def _parse_defaults_rows(doc_text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for _heading, headers, table_rows in parse_markdown_tables(doc_text):
        if "Constant" not in headers or "Value" not in headers:
            continue
        for row in table_rows:
            label = _normalize_cell(row.get("Constant", ""))
            if label:
                rows[label] = row.get("Value", "").strip()
    return rows


def _require_const(truth: GoTruth, name: str, problems: list[str]) -> object | None:
    value = truth.constant(name)
    if value is None:
        problems.append(f"Go source: could not extract unique constant {name}")
    return value


def _search_sources(truth: GoTruth, pattern: str, prefix: str | None = None) -> re.Match[str] | None:
    for rel, text in truth.sources:
        if prefix is not None and not rel.startswith(prefix):
            continue
        match = re.search(pattern, text)
        if match:
            return match
    return None


def _require_match(truth: GoTruth, pattern: str, label: str, problems: list[str], prefix: str | None = None) -> str | None:
    match = _search_sources(truth, pattern, prefix)
    if match is None:
        problems.append(f"Go source: could not extract {label} (pattern {pattern!r})")
        return None
    return match.group(1)


def _require_expr(truth: GoTruth, pattern: str, label: str, problems: list[str], prefix: str | None = None) -> object | None:
    raw = _require_match(truth, pattern, label, problems, prefix)
    if raw is None:
        return None
    value = _go_expr_value(raw.strip(), {})
    if value is None:
        problems.append(f"Go source: could not evaluate {label} expression {raw!r}")
    return value


def check_defaults_doc(doc_text: str, truth: GoTruth, repo_root: Path) -> list[str]:
    problems: list[str] = []
    rows = _parse_defaults_rows(doc_text)
    if not rows:
        return ["spec/DEFAULTS.md: no Defaults table rows found"]

    def row(label: str) -> str | None:
        if label not in rows:
            problems.append(f"spec/DEFAULTS.md: missing row {label!r}")
            return None
        return rows[label]

    def expect_duration(label: str, expected_ns: int, *, exact: bool = False) -> None:
        cell = row(label)
        if cell is None:
            return
        tokens = duration_tokens(cell)
        if exact:
            if tokens != [expected_ns]:
                problems.append(
                    f"spec/DEFAULTS.md row {label!r}: documented value {cell!r} does not match Go "
                    f"duration {expected_ns}ns"
                )
        elif expected_ns not in tokens:
            problems.append(
                f"spec/DEFAULTS.md row {label!r}: documented value {cell!r} is missing Go "
                f"duration {expected_ns}ns"
            )

    def expect_quantity(label: str, expected: int, *, exact: bool = False) -> None:
        cell = row(label)
        if cell is None:
            return
        values = quantity_values(cell)
        if exact:
            if values != [expected]:
                problems.append(
                    f"spec/DEFAULTS.md row {label!r}: documented value {cell!r} does not match Go value {expected}"
                )
        elif expected not in values:
            problems.append(
                f"spec/DEFAULTS.md row {label!r}: documented value {cell!r} is missing Go value {expected}"
            )

    def require_duration_const(name: str) -> int | None:
        value = _require_const(truth, name, problems)
        return value if isinstance(value, int) else None

    # Deadlines and derived budgets.
    backup_default = require_duration_const("DefaultBackupDeadline")
    prune_default = require_duration_const("DefaultPruneDeadline")
    restore_default = require_duration_const("DefaultRestoreDeadline")
    offline_default = require_duration_const("DefaultOfflineDrillDeadline")
    live_default = require_duration_const("DefaultLiveDrillDeadline")
    min_deadline = require_duration_const("MinDeadline")
    min_backup = require_duration_const("MinBackupDeadline")
    max_deadline = require_duration_const("MaxDeadline")
    reserve = require_duration_const("DefaultFinalizationReserve")
    backup_unit = require_duration_const("DefaultBackupUnitDeadline")
    adhoc_wait = require_duration_const("DefaultAdhocWaitDeadline")
    if backup_default is not None and min_deadline is not None and min_backup is not None and max_deadline is not None:
        expect_duration("[deadlines].backup default / min / max", backup_default)
        expect_duration("[deadlines].backup default / min / max", min_deadline)
        expect_duration("[deadlines].backup default / min / max", min_backup)
        expect_duration("[deadlines].backup default / min / max", max_deadline)
    if prune_default is not None:
        expect_duration("[deadlines].prune default", prune_default, exact=True)
    if restore_default is not None:
        expect_duration("[deadlines].restore default", restore_default, exact=True)
    if offline_default is not None:
        expect_duration("[deadlines].offline_drill default", offline_default, exact=True)
    if live_default is not None:
        expect_duration("[deadlines].live_drill default", live_default, exact=True)
    if backup_unit is not None and adhoc_wait is not None:
        expect_duration("Derived backup unit / adhoc wait defaults", backup_unit)
        expect_duration("Derived backup unit / adhoc wait defaults", adhoc_wait)
    if reserve is not None:
        expect_duration("Backup prune finalization reserve", reserve, exact=True)

    # Quiesce budgets.
    stop_budget = require_duration_const("QuiesceStopBudget")
    start_attempts = require_duration_const("QuiesceStartAttempts")
    start_attempt_budget = require_duration_const("QuiesceStartAttemptBudget")
    start_backoff = require_duration_const("QuiesceStartBackoffBudget")
    combined_budget = require_duration_const("BackupQuiesceBudget")
    stop_grace_default = truth.raw_defaults.get("quiesce", {}).get("stop_grace")
    if stop_grace_default is not None:
        parsed = parse_duration_token(stop_grace_default)
        if parsed is None:
            problems.append(f"Go source: could not parse raw quiesce.stop_grace default {stop_grace_default!r}")
        else:
            expect_duration("[quiesce].stop_grace default / min / max", parsed)
            expect_duration("[quiesce].stop_grace default / min / max", NS_PER_SECOND)
    stop_grace_max_raw = _require_expr(
        truth, r"stopGrace\s*>\s*([0-9]+\s*\*\s*time\.\w+)", "quiesce.stop_grace maximum", problems, "internal/config/"
    )
    if isinstance(stop_grace_max_raw, int):
        expect_duration("[quiesce].stop_grace default / min / max", stop_grace_max_raw)
    if stop_budget is not None:
        expect_duration("Stop convergence budget", stop_budget, exact=True)
    if (
        isinstance(start_attempts, int)
        and isinstance(start_attempt_budget, int)
        and isinstance(start_backoff, int)
        and isinstance(combined_budget, int)
    ):
        cell = row("Start retry attempts and backoff")
        if cell is not None:
            attempts_match = re.search(r"(\d+)\s+attempts", cell.replace("`", ""))
            if attempts_match is None or int(attempts_match.group(1)) != start_attempts:
                problems.append(
                    f"spec/DEFAULTS.md row 'Start retry attempts and backoff': documented attempts do not match "
                    f"Go QuiesceStartAttempts={start_attempts}"
                )
            expect_duration("Start retry attempts and backoff", start_attempt_budget)
            expect_duration("Start retry attempts and backoff", start_backoff)
            if min_backup is not None:
                expect_duration("Start retry attempts and backoff", min_backup)
    if isinstance(start_attempt_budget, int) and isinstance(start_attempts, int) and isinstance(start_backoff, int):
        normal_budget = start_attempt_budget * start_attempts + start_backoff
        expect_duration("Normal quiesce start retry/backoff budget", normal_budget)

    # Lease and exclusion polling.
    lease_default = truth.raw_defaults.get("lease", {}).get("ttl")
    if lease_default is not None:
        parsed = parse_duration_token(lease_default)
        if parsed is None:
            problems.append(f"Go source: could not parse raw lease.ttl default {lease_default!r}")
        else:
            expect_duration("Default lease TTL", parsed, exact=True)
            heartbeat_cell = row("Heartbeat interval")
            if heartbeat_cell is not None:
                if "TTL/3" not in heartbeat_cell or parsed // 3 not in duration_tokens(heartbeat_cell):
                    problems.append(
                        f"spec/DEFAULTS.md row 'Heartbeat interval': documented value {heartbeat_cell!r} "
                        f"does not match Go TTL/3 default ({parsed // 3}ns)"
                    )
    poll_window = require_duration_const("leaseExclusionPollWindow")
    if poll_window is not None:
        expect_duration("Production live-lease exclusion poll", poll_window, exact=True)

    # Drill constants.
    drill_defaults = truth.raw_defaults.get("drill", {})
    if "offline_every" in drill_defaults and "live_every" in drill_defaults:
        offline_ns = parse_duration_token(drill_defaults["offline_every"])
        live_ns = parse_duration_token(drill_defaults["live_every"])
        if offline_ns is None or live_ns is None:
            problems.append("Go source: could not parse raw drill cadence defaults")
        else:
            expect_duration("[drill].offline_every / live_every defaults", offline_ns)
            expect_duration("[drill].offline_every / live_every defaults", live_ns)
    if "grace" in drill_defaults:
        grace_ns = parse_duration_token(drill_defaults["grace"])
        if grace_ns is None:
            problems.append("Go source: could not parse raw drill.grace default")
        else:
            expect_duration("[drill].grace default", grace_ns, exact=True)
    verify_timeout = require_duration_const("liveVerifyCommandTimeout")
    if verify_timeout is not None:
        expect_duration("Operator live_verify_command timeout", verify_timeout, exact=True)
    verify_limit = require_duration_const("LiveVerifyOutputLimit")
    if isinstance(verify_limit, int):
        expect_quantity("Live-verify captured output bound", verify_limit)
    stale_age = require_duration_const("staleDrillAge")
    if stale_age is not None:
        expect_duration("Offline stale scratch age", stale_age, exact=True)

    # Probe cleanup timeouts.
    probe_cleanup = _require_expr(
        truth,
        r"cleanupCtx,\s*cancel\s*:=\s*context\.WithTimeout\(context\.WithoutCancel\(ctx\),\s*([^)]+)\)",
        "conditional-write probe cleanup timeout",
        problems,
        "internal/s3store/",
    )
    if isinstance(probe_cleanup, int):
        expect_duration("Conditional-write cleanup context", probe_cleanup, exact=True)
    sentinel_cleanup = require_duration_const("probeCleanupTimeout")
    if sentinel_cleanup is not None:
        expect_duration("Live-target sentinel probe cleanup timeout", sentinel_cleanup, exact=True)

    # SSH defaults.
    command_timeout = require_duration_const("defaultCommandTimeout")
    if command_timeout is not None:
        expect_duration("Default per-command SSH timeout", command_timeout, exact=True)
    connect_timeout = _require_expr(
        truth, r"connectTimeout\s*=\s*([0-9]+\s*\*\s*time\.\w+)", "SSH connect timeout default", problems, "internal/sshx/"
    )
    keepalive_interval = _require_match(
        truth, r"ServerAliveInterval=(\d+)", "SSH keepalive interval", problems, "internal/sshx/"
    )
    keepalive_count = _require_match(
        truth, r"ServerAliveCountMax=(\d+)", "SSH keepalive count", problems, "internal/sshx/"
    )
    if isinstance(connect_timeout, int):
        expect_duration("Connect timeout / keepalive interval / count", connect_timeout)
    if keepalive_interval is not None:
        expect_duration("Connect timeout / keepalive interval / count", int(keepalive_interval) * NS_PER_SECOND)
    if keepalive_count is not None:
        cell = row("Connect timeout / keepalive interval / count")
        if cell is not None and int(keepalive_count) not in quantity_values(cell):
            problems.append(
                f"spec/DEFAULTS.md row 'Connect timeout / keepalive interval / count': documented value "
                f"{cell!r} is missing Go ServerAliveCountMax={keepalive_count}"
            )

    skew = require_duration_const("ClockSkewTolerance")
    if skew is not None:
        expect_duration("Host clock skew tolerance", skew, exact=True)

    # Buffers and bounds.
    captured = require_duration_const("maxCapturedOutputBytes")
    if isinstance(captured, int):
        expect_quantity("Backup remote stdout/stderr captured per stream", captured)
    redacting = require_duration_const("MaxRedactingLineBytes")
    if isinstance(redacting, int):
        expect_quantity("Redacting writer line bound / live-drill stderr tail", redacting)
    live_tail = _require_expr(
        truth, r"tailBuffer\{limit:\s*([^}]+)\}", "live-drill stderr tail limit", problems, "internal/flow/drill/"
    )
    if isinstance(live_tail, int):
        expect_quantity("Redacting writer line bound / live-drill stderr tail", live_tail)
    ping_body = _require_expr(
        truth, r"BoundedRedact\(body,\s*[^,]+,\s*(\d+)\)", "healthchecks ping body bound", problems, "internal/flow/core/"
    )
    if isinstance(ping_body, int):
        expect_quantity("Healthchecks ping body bound", ping_body)
    driver_error = require_duration_const("maxDriverErrorOutputBytes")
    if isinstance(driver_error, int):
        expect_quantity("Driver error output bound", driver_error, exact=True)
    postgres_globals = require_duration_const("maxPostgresGlobals")
    if isinstance(postgres_globals, int):
        expect_quantity("pg_dumpall globals capture bound", postgres_globals)
    compose_nodes = require_duration_const("maxComposeYAMLNodes")
    if isinstance(compose_nodes, int):
        expect_quantity("Compose YAML expanded node cap", compose_nodes, exact=True)

    # Manifests.
    postgres_version = _require_match(
        truth,
        r'buildDatabaseManifest\("postgres",\s*[^,]+,\s*(\d+),\s*pipeline\.sha256',
        "postgres manifest version",
        problems,
        "internal/drivers/",
    )
    mysql_version = _require_match(
        truth,
        r'buildDatabaseManifest\("mysql",\s*[^,]+,\s*(\d+),\s*pipeline\.sha256',
        "mysql manifest version",
        problems,
        "internal/drivers/",
    )
    sqlite_version = _require_match(
        truth,
        r'buildDatabaseManifest\("sqlite",\s*"main",\s*(\d+),\s*pipeline\.sha256',
        "sqlite manifest version",
        problems,
        "internal/drivers/",
    )
    db_cell = row("Current database manifest version")
    if db_cell is not None:
        if postgres_version is not None and not re.search(rf"\b{postgres_version}\b[^;]*postgres", db_cell):
            problems.append(
                f"spec/DEFAULTS.md row 'Current database manifest version': documented value {db_cell!r} "
                f"does not match Go postgres/mysql manifest version {postgres_version}"
            )
        if mysql_version is not None and mysql_version != postgres_version:
            problems.append(
                f"Go source: postgres manifest version {postgres_version} != mysql manifest version {mysql_version}"
            )
        if sqlite_version is not None and not re.search(rf"\b{sqlite_version}\b[^;]*sqlite", db_cell):
            problems.append(
                f"spec/DEFAULTS.md row 'Current database manifest version': documented value {db_cell!r} "
                f"does not match Go sqlite manifest version {sqlite_version}"
            )
    tree_version = _require_match(
        truth,
        r"return\s+treeManifestForVersion\(root,\s*(\d+)\)",
        "tree manifest version",
        problems,
        "internal/drivers/",
    )
    tree_cell = row("Current tree manifest version")
    if tree_cell is not None and tree_version is not None:
        if not re.search(rf"`?{tree_version}`?\b", tree_cell):
            problems.append(
                f"spec/DEFAULTS.md row 'Current tree manifest version': documented value {tree_cell!r} "
                f"does not match Go tree manifest version {tree_version}"
            )
    helper_image = _require_const(truth, "DefaultSQLiteHelperImage", problems)
    if isinstance(helper_image, str):
        cell = row("Default pinned helper image")
        if cell is not None and helper_image not in cell:
            problems.append(
                f"spec/DEFAULTS.md row 'Default pinned helper image': documented value {cell!r} "
                f"does not match Go DefaultSQLiteHelperImage {helper_image!r}"
            )
    batch_size = require_duration_const("manifestCountBatchSize")
    if isinstance(batch_size, int):
        expect_quantity("Manifest row-count UNION ALL batch size", batch_size, exact=True)
    concurrency = require_duration_const("manifestCountConcurrency")
    if isinstance(concurrency, int):
        expect_quantity("Manifest row-count parallel batch concurrency (postgres)", concurrency, exact=True)

    # Derived names.
    env_key_body = _function_body(truth.source_text("internal/config/"), "EnvKey") or ""
    env_key_match = re.search(r"sum\[:(\d+)\]", env_key_body)
    env_key_cell = row("EnvKey suffix length")
    if env_key_cell is not None:
        if env_key_match is None:
            problems.append("Go source: could not extract EnvKey hash suffix length")
        else:
            expected_hex = int(env_key_match.group(1)) * 2
            if expected_hex not in quantity_values(env_key_cell):
                problems.append(
                    f"spec/DEFAULTS.md row 'EnvKey suffix length': documented value {env_key_cell!r} "
                    f"does not match Go EnvKey suffix {expected_hex} hex chars"
                )
    unit_body = _function_body(truth.source_text("internal/provision/"), "UnitNames") or ""
    unit_match = re.search(r"hex\.EncodeToString\(sum\[:(\d+)\]\)", unit_body)
    unit_cell = row("Unit hash length")
    if unit_cell is not None:
        if unit_match is None:
            problems.append("Go source: could not extract UnitNames hash length")
        else:
            expected_hex = int(unit_match.group(1)) * 2
            if expected_hex not in quantity_values(unit_cell):
                problems.append(
                    f"spec/DEFAULTS.md row 'Unit hash length': documented value {unit_cell!r} "
                    f"does not match Go UnitNames hash {expected_hex} hex chars"
                )

    # CI timing budgets.
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    budgets = []
    if ci_path.is_file():
        budgets = [int(value) for value in re.findall(r"--budget-ms\s+(\d+)", ci_path.read_text(encoding="utf-8"))]
    budget_cell = row("Tier 1 / Tier 2 timing budgets in CI")
    if budget_cell is not None:
        if len(budgets) < 2:
            problems.append("Go source: could not extract Tier 1/Tier 2 --budget-ms from .github/workflows/ci.yml")
        else:
            tokens = duration_tokens(budget_cell)
            for milliseconds in budgets[:2]:
                expected_ns = milliseconds * NS_PER_MS
                if expected_ns not in tokens:
                    problems.append(
                        f"spec/DEFAULTS.md row 'Tier 1 / Tier 2 timing budgets in CI': documented value "
                        f"{budget_cell!r} is missing CI budget {milliseconds}ms"
                    )
    return problems


def resolve_spec_dir(explicit: str | None, repo_root: Path) -> Path:
    candidates: list[tuple[str, Path]] = []
    if explicit:
        candidates.append(("--spec-dir", Path(explicit)))
    env_value = os.environ.get("FUDGE_SPEC_DIR")
    if env_value:
        candidates.append(("FUDGE_SPEC_DIR", Path(env_value)))
    if not explicit and not env_value:
        candidates.append(("local ../spec", repo_root.parent / "spec"))
        candidates.append(("CI ./spec", repo_root / "spec"))
    tried = []
    for source, candidate in candidates:
        resolved = candidate.expanduser().resolve()
        tried.append(f"{source}: {resolved}")
        if (resolved / "DEFAULTS.md").is_file() and (resolved / "check_traceability.py").is_file():
            return resolved
    raise FileNotFoundError(
        "spec repository not found; tried:\n  " + "\n  ".join(tried) +
        "\npass --spec-dir <path> or set FUDGE_SPEC_DIR (local default ../spec, CI fallback ./spec)"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec-dir", help="spec repository path (default: FUDGE_SPEC_DIR, ../spec, or ./spec)")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT), help="fudgedr repository root")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).expanduser().resolve()
    try:
        spec_dir = resolve_spec_dir(args.spec_dir, repo_root)
    except FileNotFoundError as error:
        print(f"doc drift check failed: {error}", file=sys.stderr)
        return 2
    defaults_path = spec_dir / "DEFAULTS.md"
    reference_path = repo_root / "docs" / "reference-config.md"
    if not reference_path.is_file():
        print(f"doc drift check failed: missing {reference_path}", file=sys.stderr)
        return 2
    truth = load_go_truth(repo_root)
    problems = []
    problems.extend(check_defaults_doc(defaults_path.read_text(encoding="utf-8"), truth, repo_root))
    problems.extend(check_reference_config(reference_path.read_text(encoding="utf-8"), truth))
    if problems:
        print("doc drift check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"doc drift check passed: spec={spec_dir} docs={reference_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
