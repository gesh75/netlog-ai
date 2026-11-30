# CodeQL security alerts — fix notes (branch `plan/security-codeql-fixes`)

Base: `origin/main` 9cfdce0. The 36 open CodeQL alerts (Dependabot 0,
Secret Scanning 0, Code Scanning 36) were addressed in waves on this
branch. **Alerts clear from the GitHub Security tab only after this
branch is merged to `main` and CodeQL rescans** — pushing the branch
alone does not clear them. Items marked "dismiss in GitHub" below can
be dismissed as `Won't fix` / `Used in tests` with the reason given.

## Fixed on this branch

### Critical (4)
- `py/full-ssrf` (`servicenow_sync.py`) and 2× `py/partial-ssrf`
  (`itsm.py` Jira + ServiceNow clients): the host was already pinned by
  `validate_outbound_url` / `safe_urlopen`, but the *path* was assembled
  per call from caller/API-reflected values. Added
  `sources/base.py::validate_api_path()` and an endpoint allowlist at
  every request site (`_JIRA_PATHS`, `_SNOW_PATHS`, `_SNOW_SYNC_PATHS`),
  plus re-validation of the fully built URL (https, SSRF-checked)
  before the request. Dynamic segments (Jira issue keys, ServiceNow
  `sys_id`s) must match a single-segment allowlist — no `/`, `..`, or
  control characters.
- `py/command-line-injection` (`adapters/frr.py:99`): `frr_docker_logs`
  passed the caller-supplied container name straight into the `docker
  logs` argv. It now validates the name against `is_docker_name`, coerces
  and range-checks `tail` (1–10000), and rejects flag-like/whitespace
  `since` values before anything reaches docker. (The `docker exec`
  paths in `network_tool.py` already enforce the lab-inventory
  allowlist via `frr.is_lab_container`.)

### High / Medium (7 + 5 XSS)
- 5× `py/reflective-xss` (`web/blueprints/sites.py:163, 252, 255, 270,
  283`): one genuine hole fixed — `reports.to_html_site()` interpolated
  the finding `severity` (POSTed `analysis_result`, attacker-shaped)
  unescaped into a class attribute, and the site score unescaped into
  the page. Severity is now pinned to the
  `critical/high/medium/low` allowlist and the score coerced to `int`;
  every other report field was already `html.escape()`d. The four
  `text/*` returns (Markdown/YAML/Python/CSV) already carry explicit
  non-HTML `Content-Type`s plus the app-wide
  `X-Content-Type-Options: nosniff` (verified live on all five
  responses); if CodeQL still lists them after rescan, dismiss as
  false positive — a browser cannot execute them as HTML.
- `py/path-injection` (`web/blueprints/analysis.py:114`): the requested
  path is now `resolve()`d once up front and the resolved path is used
  for the allow-check and every later open, so `..` / symlink components
  cannot slip between check and read. (`_path_allowed` already resolved
  internally; this closes the check/use gap.)
- `py/redos` (`topology_infer.py:115`): the Nokia SRL interface-block
  regex had an unbounded `.*?` before `^\s*}\s*$`, making `finditer`
  quadratic (measured 3.2 s for a 155 KiB adversarial config with
  unclosed blocks). Body bounded to `.{0,8192}?` — 0.33 s after the fix;
  legitimate blocks still match.
- `py/log-injection` (`sources/manager.py:79`): new `_log_safe()`
  strips CR/LF from request-controlled source ids/names before the log
  calls in `add` / `remove` / `shutdown` / env-load.
- `py/bind-socket-all-network-interfaces` (`sources/snmp.py:223`): the
  SNMP trap receiver no longer defaults to `0.0.0.0` — default bind is
  now `127.0.0.1`, matching the syslog listener. **Behaviour change:**
  operators needing traps from remote devices must set bind explicitly
  (config extra `bind`, `--snmp-bind`, or `NETLOG_SOURCE_traps_BIND`).
  The init wizard's explicit `DEFAULT_SNMP_BIND = "0.0.0.0"` was left
  alone (operator-chosen at setup time).

### Medium — stack-trace exposure (20 claimed)
- New shared helper `web/errors.py::safe_error_message()`: logs the
  full exception + traceback server-side, returns a generic
  `"Request failed — see server logs for details."` message. Applied at
  every exception-text-in-response site in the blueprints (analysis,
  core spool status, incidents, remediation, sources) and to the
  NetTool proxy stderr previously echoed in the `/api/run` 502 body and
  the `_topology_from_body` error path in `web/app.py`. Verified:
  no `str(exc)` / `str(e)` remains anywhere under
  `src/ai_log_analyzer/web/`.
- **Count note:** 14 such sites exist in the code on `origin/main`
  (13 `str(exc)` in JSON bodies + spool + proxy stderr), not 20 — the
  other 6 in the alert list are duplicates / refer to older code.
- **Behaviour change (intended):** API error bodies no longer carry
  exception text. Five tests that asserted specific validation text
  were updated to assert the generic message
  (`test_web_security.py`, `test_web_remediation_itsm.py`,
  `test_web_correlate_triage.py`, `test_web_v2_dashboard.py`).

## Already fixed in code — no change needed
- `py/weak-sensitive-data-hashing` (`rbac.py:71`): token digests already
  use `hashlib.sha256`. Dismiss in GitHub as fixed / false positive.

## Won't fix — dismiss in GitHub with these reasons
- `py/weak-sensitive-data-hashing` (`snmp_proto.py:303`,
  `dedup.py:269`): **Won't fix — required by standard / not security
  data.** `snmp_proto.py` implements RFC 3414 §2.6 SNMPv3 USM key
  derivation, which mandates MD5/SHA-1; `dedup.py` uses SHA-1 only as
  a non-security cluster fingerprint for log-template dedup.
- `py/insecure-protocol` (`tests/test_durable_ingest.py:323`):
  **Used in tests.** Loopback-only TLS test (`127.0.0.1`) with a
  locally minted certificate as the trust anchor.

## Quality gates (all run on this branch)
- `pytest -q` (full suite, 2,412 tests collected): 19 failures — the
  **identical** 19 failures on pristine `origin/main` (verified on a
  `9cfdce0` worktree), so zero new failures. Causes: sandbox blocks
  loopback UDP (`PermissionError`, most ingest/syslog/tail tests),
  one pre-existing Hypothesis property failure in
  `test_sanitize_is_idempotent_on_config_like_text` (fails on pristine
  main with the same saved example), and `test_docs_env.py` env-var
  documentation drift.
- `ruff check .`: clean. (`ruff format` is NOT enforced by this repo —
  the touched files were already unformatted on `main`; no whole-file
  reformatting was done.)
- `mypy` (per `pyproject.toml`): `Success: no issues found in 108
  source files`.
