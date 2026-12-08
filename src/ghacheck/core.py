"""Core line/indentation-aware GitHub Actions workflow parser and security rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import re
from typing import Iterable


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    path: str
    line: int
    message: str
    hint: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "hint": self.hint,
        }


@dataclass
class _Step:
    line: int
    uses: str | None = None
    uses_line: int = 0
    with_ref: str | None = None
    with_ref_line: int = 0
    run_lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class _Job:
    name: str
    line: int
    has_permissions: bool = False
    has_timeout: bool = False
    is_reusable_call: bool = False
    uses: str | None = None
    uses_line: int = 0
    steps: list[_Step] = field(default_factory=list)


@dataclass
class _Workflow:
    has_pull_request_target: bool = False
    has_top_permissions: bool = False
    write_all_lines: list[tuple[int, str]] = field(default_factory=list)
    jobs: list[_Job] = field(default_factory=list)


_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}")
_DEPRECATED_CMD_RE = re.compile(r"::(set-output|save-state|set-env|add-path)\b")
_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")
_PR_HEAD_REF_RE = re.compile(r"\b(?:github\.event\.pull_request\.head(?:\.[A-Za-z0-9_]+)?|github\.head_ref)\b")
_UNTRUSTED_CONTEXT_RE = re.compile(
    r"\b("
    r"github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|github\.event\.(?:comment|review|review_comment)\.body"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.event\.pages(?:\[[^\]]+\]|\.[A-Za-z0-9_*]+)\.page_name"
    r"|github\.event\.commits(?:\[[^\]]+\]|\.[A-Za-z0-9_*]+)\.(?:message|author\.email|author\.name)"
    r"|github\.event\.head_commit\.(?:message|author\.email|author\.name)"
    r"|github\.event\.workflow_run\.(?:head_branch|head_commit\.(?:message|author\.email|author\.name))"
    r"|github\.head_ref"
    r")\b"
)

ALL_RULES: dict[str, tuple[Severity, str]] = {
    "GHA001": (Severity.HIGH, "pull_request_target with untrusted PR head checkout"),
    "GHA002": (Severity.HIGH, "Untrusted GitHub context interpolated directly in run:"),
    "GHA003": (Severity.MEDIUM, "Missing explicit permissions block or write-all permissions"),
    "GHA004": (Severity.MEDIUM, "Action not pinned to a full 40-character commit SHA"),
    "GHA005": (Severity.LOW, "Deprecated GitHub Actions runner command"),
    "GHA006": (Severity.LOW, "Job missing timeout-minutes"),
}


def _strip_comment(value: str) -> str:
    in_s = in_d = esc = False
    for i, ch in enumerate(value):
        if esc:
            esc = False
            continue
        if in_d and ch == "\\":
            esc = True
        elif ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or value[i - 1].isspace()):
            return value[:i].rstrip()
    return value.rstrip()


def _unquote(value: str) -> str:
    s = value.strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"') else s


def _split_kv(text: str) -> tuple[str, str] | None:
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d and (i + 1 == len(text) or text[i + 1].isspace()):
            key = _unquote(text[:i].strip())
            return (key, text[i + 1 :].strip()) if key else None
    return None


def _extract_inline_ref(mapping_text: str) -> str | None:
    inner = mapping_text.strip()
    if not (inner.startswith("{") and inner.endswith("}")):
        return None
    for part in inner[1:-1].split(","):
        kv = _split_kv(part.strip())
        if kv and kv[0] == "ref":
            return _unquote(_strip_comment(kv[1]))
    return None


def _parse_workflow(text: str) -> _Workflow:
    wf = _Workflow()
    section: str | None = None
    on_indent = job_indent = prop_indent = step_indent = field_indent = with_indent = None
    in_steps = in_with = in_run = False
    run_indent = 0
    job: _Job | None = None
    step: _Step | None = None

    def handle_step_field(field_text: str, f_indent: int, lineno: int) -> None:
        nonlocal in_with, with_indent, in_run, run_indent
        assert step is not None
        kv = _split_kv(field_text)
        if not kv:
            return
        key, raw_val = kv
        val = _strip_comment(raw_val)
        if key == "uses":
            step.uses, step.uses_line = _unquote(val), lineno
        elif key == "with":
            inline_ref = _extract_inline_ref(val)
            if inline_ref is not None:
                step.with_ref, step.with_ref_line = inline_ref, lineno
            else:
                in_with, with_indent = True, f_indent
        elif key == "run":
            if val and not _BLOCK_SCALAR_RE.match(val):
                step.run_lines.append((lineno, raw_val))
            in_run, run_indent = True, f_indent

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        expanded = raw_line.replace("\t", "  ")
        stripped = expanded.lstrip(" ")
        indent = len(expanded) - len(stripped)

        if in_run:
            if not stripped:
                continue
            if indent > run_indent:
                assert step is not None
                step.run_lines.append((lineno, expanded))
                continue
            in_run = False

        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue

        if indent == 0:
            section = job = step = None
            on_indent = job_indent = prop_indent = step_indent = field_indent = with_indent = None
            in_steps = in_with = False
            kv = _split_kv(stripped)
            if not kv:
                continue
            key, val = kv[0], _strip_comment(kv[1])
            if key == "on":
                section = "on"
                if val.startswith("[") and val.endswith("]"):
                    if "pull_request_target" in [_unquote(x) for x in val[1:-1].split(",")]:
                        wf.has_pull_request_target = True
                elif _unquote(val) == "pull_request_target":
                    wf.has_pull_request_target = True
            elif key == "permissions":
                section, wf.has_top_permissions = "permissions", True
                if _unquote(val).lower() == "write-all":
                    wf.write_all_lines.append((lineno, "workflow"))
            elif key == "jobs":
                section = "jobs"
            continue

        if section == "on":
            on_indent = indent if on_indent is None else on_indent
            if indent == on_indent:
                if stripped.startswith("- "):
                    if _unquote(_strip_comment(stripped[2:].strip())) == "pull_request_target":
                        wf.has_pull_request_target = True
                elif (kv := _split_kv(stripped)) and kv[0] == "pull_request_target":
                    wf.has_pull_request_target = True
            continue

        if section != "jobs":
            continue

        job_indent = indent if job_indent is None else job_indent
        if indent == job_indent:
            if kv := _split_kv(stripped):
                job = _Job(name=kv[0], line=lineno)
                wf.jobs.append(job)
                prop_indent = step_indent = field_indent = with_indent = None
                in_steps = in_with = False
                step = None
            continue

        if job is None or indent < job_indent:
            continue

        prop_indent = indent if prop_indent is None else prop_indent
        if indent == prop_indent:
            in_steps = in_with = False
            step = None
            with_indent = None
            if not (kv := _split_kv(stripped)):
                continue
            key, val = kv[0], _unquote(_strip_comment(kv[1]))
            if key == "permissions":
                job.has_permissions = True
                if val.lower() == "write-all":
                    wf.write_all_lines.append((lineno, f"job '{job.name}'"))
            elif key == "timeout-minutes":
                job.has_timeout = True
            elif key == "uses":
                job.is_reusable_call, job.uses, job.uses_line = True, val, lineno
            elif key == "steps":
                in_steps, step_indent = True, None
            continue

        if not in_steps or indent < prop_indent:
            continue

        step_indent = indent if step_indent is None else step_indent
        if indent == step_indent and (stripped == "-" or stripped.startswith("- ")):
            step = _Step(line=lineno)
            job.steps.append(step)
            in_with, with_indent = False, None
            if stripped.startswith("- "):
                rest = stripped[2:].lstrip(" ")
                field_indent = indent + (len(stripped) - len(rest))
                handle_step_field(rest, field_indent, lineno)
            else:
                field_indent = None
            continue

        if step is None:
            continue

        if in_with and with_indent is not None and indent <= with_indent:
            in_with, with_indent = False, None

        if in_with:
            if (kv := _split_kv(stripped)) and kv[0] == "ref":
                step.with_ref, step.with_ref_line = _unquote(_strip_comment(kv[1])), lineno
            continue

        field_indent = indent if field_indent is None else field_indent
        if indent == field_indent:
            handle_step_field(stripped, indent, lineno)

    return wf


def _check_uses_pinned(uses: str, line: int, path: str, allow_official: bool) -> Finding | None:
    if not uses or uses.startswith(("./", "../", "docker://")):
        return None
    action_name, ref = uses.rsplit("@", 1) if "@" in uses else (uses, "")
    if (allow_official and action_name.lower().startswith("actions/")) or _SHA_RE.match(ref):
        return None
    return Finding(
        "GHA004",
        Severity.MEDIUM,
        path,
        line,
        f"Action '{uses}' is not pinned to a full 40-character commit SHA",
        "Pin to a full commit SHA (e.g. owner/repo@<40-char-sha> # v4)",
    )


def check_text(
    text: str,
    path: str = "<stdin>",
    *,
    allow_official: bool = False,
    ignore: Iterable[str] = (),
) -> list[Finding]:
    """Lint GitHub Actions workflow YAML text and return sorted findings."""
    ignored = {r.strip().upper() for r in ignore if r.strip()}
    wf = _parse_workflow(text)
    findings: list[Finding] = []

    def add(rule: str, sev: Severity, line: int, msg: str, hint: str) -> None:
        if rule not in ignored:
            findings.append(Finding(rule, sev, path, line, msg, hint))

    for lineno, scope in wf.write_all_lines:
        add(
            "GHA003", Severity.MEDIUM, lineno,
            f"Overly broad 'permissions: write-all' set on {scope}",
            "Grant least-privilege permissions (e.g. 'permissions: { contents: read }')",
        )
    if not wf.has_top_permissions and (not wf.jobs or any(not j.has_permissions for j in wf.jobs)):
        add(
            "GHA003", Severity.MEDIUM, 1,
            "Workflow is missing an explicit top-level 'permissions:' block",
            "Add 'permissions:\\n  contents: read' at workflow or job level",
        )

    for job in wf.jobs:
        if not job.is_reusable_call and not job.has_timeout:
            add(
                "GHA006", Severity.LOW, job.line,
                f"Job '{job.name}' is missing 'timeout-minutes'",
                "Set 'timeout-minutes: 15' (or appropriate limit) to prevent runaway runs",
            )
        if "GHA004" not in ignored and job.uses:
            if f := _check_uses_pinned(job.uses, job.uses_line, path, allow_official):
                findings.append(f)

        for step in job.steps:
            if (
                wf.has_pull_request_target
                and step.uses
                and step.uses.lower().startswith("actions/checkout@")
                and step.with_ref
                and _PR_HEAD_REF_RE.search(step.with_ref)
            ):
                add(
                    "GHA001", Severity.HIGH, step.with_ref_line or step.uses_line,
                    "pull_request_target checks out untrusted PR head code",
                    "Avoid checking out PR head in pull_request_target or use pull_request trigger",
                )

            if "GHA004" not in ignored and step.uses:
                if f := _check_uses_pinned(step.uses, step.uses_line, path, allow_official):
                    findings.append(f)

            for lineno, run_line in step.run_lines:
                seen_ctx: set[str] = set()
                for expr_match in _EXPR_RE.finditer(run_line):
                    for ctx_match in _UNTRUSTED_CONTEXT_RE.finditer(expr_match.group(1)):
                        ctx = ctx_match.group(1)
                        if ctx not in seen_ctx:
                            seen_ctx.add(ctx)
                            add(
                                "GHA002", Severity.HIGH, lineno,
                                f"Potential script injection via '${{{{ {ctx} }}}}' in run:",
                                "Pass untrusted values through an env: variable instead of inline ${{ ... }}",
                            )
                if not run_line.lstrip().startswith("#"):
                    if cmd_match := _DEPRECATED_CMD_RE.search(run_line):
                        add(
                            "GHA005", Severity.LOW, lineno,
                            f"Deprecated runner command '::{cmd_match.group(1)}' used in run:",
                            "Use $GITHUB_OUTPUT, $GITHUB_STATE, $GITHUB_ENV, or $GITHUB_PATH",
                        )

    findings.sort(key=lambda item: (item.path, item.line, item.rule))
    return findings


def check_file(
    path: str | Path,
    *,
    allow_official: bool = False,
    ignore: Iterable[str] = (),
) -> list[Finding]:
    """Read and lint a single workflow file."""
    file_path = Path(path)
    return check_text(
        file_path.read_text(encoding="utf-8"),
        str(file_path),
        allow_official=allow_official,
        ignore=ignore,
    )


def discover_workflows(paths: Iterable[str | Path] = ()) -> list[Path]:
    """Resolve workflow YAML files from explicit paths or cwd/.github/workflows."""
    raw = [Path(p) for p in paths]
    if not raw:
        default_dir = Path(".github") / "workflows"
        if not default_dir.is_dir():
            return []
        return sorted(p for p in default_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml"))

    found: list[Path] = []
    seen: set[Path] = set()
    for p in raw:
        if p.is_dir():
            search_dir = p / ".github" / "workflows" if (p / ".github" / "workflows").is_dir() else p
            for c in sorted(search_dir.iterdir()):
                if c.is_file() and c.suffix.lower() in (".yml", ".yaml") and c not in seen:
                    seen.add(c)
                    found.append(c)
        elif p not in seen:
            seen.add(p)
            found.append(p)
    return found


def check_paths(
    paths: Iterable[str | Path] = (),
    *,
    allow_official: bool = False,
    ignore: Iterable[str] = (),
) -> tuple[list[Path], list[Finding], list[str]]:
    """Lint discovered workflow files, returning (files, findings, errors)."""
    files = discover_workflows(paths)
    findings: list[Finding] = []
    errors: list[str] = []
    for f in files:
        if not f.is_file():
            errors.append(f"File not found: {f}")
            continue
        try:
            findings.extend(check_file(f, allow_official=allow_official, ignore=ignore))
        except OSError as exc:
            errors.append(f"Cannot read {f}: {exc}")
    return files, findings, errors
