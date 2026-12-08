# ghacheck

[![CI](https://github.com/rfc1180/ghacheck/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/ghacheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Zero-dependency offline security & hygiene linter for GitHub Actions workflows (`.github/workflows/*.yml`, `*.yaml`). Python 3.10+ stdlib only — no PyYAML, no network calls, instant startup.

## Install & Run

Run directly without installing via `uvx`:

```bash
uvx --from git+https://github.com/rfc1180/ghacheck ghacheck
```

Or install with `pip`:

```bash
pip install git+https://github.com/rfc1180/ghacheck
ghacheck
```

## Example Output

```text
$ ghacheck .github/workflows/pr-labeler.yml
HIGH   GHA001 .github/workflows/pr-labeler.yml:14  pull_request_target checks out untrusted PR head code
       -> Avoid checking out PR head in pull_request_target or use pull_request trigger
HIGH   GHA002 .github/workflows/pr-labeler.yml:18  Potential script injection via '${{ github.event.pull_request.title }}' in run:
       -> Pass untrusted values through an env: variable instead of inline ${{ ... }}
MEDIUM GHA003 .github/workflows/pr-labeler.yml:1  Workflow is missing an explicit top-level 'permissions:' block
       -> Add 'permissions:\n  contents: read' at workflow or job level
MEDIUM GHA004 .github/workflows/pr-labeler.yml:12  Action 'actions/checkout@v4' is not pinned to a full 40-character commit SHA
       -> Pin to a full commit SHA (e.g. owner/repo@<40-char-sha> # v4)
LOW    GHA005 .github/workflows/pr-labeler.yml:19  Deprecated runner command '::set-output' used in run:
       -> Use $GITHUB_OUTPUT, $GITHUB_STATE, $GITHUB_ENV, or $GITHUB_PATH
LOW    GHA006 .github/workflows/pr-labeler.yml:8  Job 'label' is missing 'timeout-minutes'
       -> Set 'timeout-minutes: 15' (or appropriate limit) to prevent runaway runs

Checked 1 workflow(s): 2 high, 2 medium, 2 low
```

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `GHA001` | `HIGH` | `pull_request_target` combined with `actions/checkout` referencing untrusted PR head (`github.event.pull_request.head` / `github.head_ref`) |
| `GHA002` | `HIGH` | Script injection risk: untrusted GitHub context (`issue.title`, `pull_request.body`, `comment.body`, `head_ref`, etc.) interpolated directly in `run:` |
| `GHA003` | `MEDIUM` | Missing explicit `permissions:` block or overly broad `permissions: write-all` |
| `GHA004` | `MEDIUM` | Action not pinned to a full 40-character commit SHA (ignores local `./` and `docker://` actions) |
| `GHA005` | `LOW` | Deprecated runner commands (`::set-output`, `::save-state`, `::set-env`, `::add-path`) |
| `GHA006` | `LOW` | Job missing `timeout-minutes` (runaway CI minutes risk) |

## CLI Options

```text
ghacheck [paths...]
```

If no `paths` are given, `ghacheck` auto-discovers `.github/workflows/*.yml` and `*.yaml` in the current directory.

| Flag | Description |
| --- | --- |
| `--json` | Output structured JSON report |
| `--strict` | Exit with code `2` when `MEDIUM` or `LOW` findings exist |
| `--allow-official` | Do not flag unpinned `actions/*` references for `GHA004` |
| `--ignore RULES` | Comma-separated rule IDs to skip (e.g. `--ignore GHA004,GHA006`) |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `--version` | Show version and exit |

### Exit Codes

- `0` — clean (or only `MEDIUM`/`LOW` warnings without `--strict`)
- `1` — one or more `HIGH` findings, or file/usage error
- `2` — one or more `MEDIUM`/`LOW` warnings with `--strict`

## Related

- [`dockaudit`](https://github.com/rfc1180/dockaudit) — Zero-dependency Dockerfile security & hygiene linter
- [`sshlint`](https://github.com/rfc1180/sshlint) — Zero-dependency SSH config & `sshd_config` security linter

## License

MIT
