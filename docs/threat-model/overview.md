# Threat model — for Pipeward itself

A security tool is attack surface. This document states what Pipeward does
with the untrusted input it consumes and what it guarantees about its own
behavior.

## What Pipeward consumes

Pipeline definition files from arbitrary repositories: GitHub/Forgejo/Gitea
workflows and `action.yml` composite actions, `.gitlab-ci.yml`, `Jenkinsfile`,
and `azure-pipelines*.yml`. These are **untrusted input**, because a scanned
repository may be attacker-controlled.

The same applies to the repository's own `.pipeward.yml` and baseline file.
When Pipeward gates a pull request, the PR author can edit both. See
[Configuration is attacker-editable](#configuration-is-attacker-editable)
below.

## Guarantees

1. **Never executes pipeline content.** Files are parsed (ruamel.yaml for
   YAML; a regex/structural scanner for Groovy). No `eval`, no subprocess of
   scanned content, no Groovy runtime. The Jenkins parser deliberately trades
   fidelity for safety — Groovy cannot be evaluated safely, so it never is.
2. **No network access at scan time.** No resolving action tags against a
   registry, no fetching called workflows, no telemetry. `pip install` is the
   only network-touching operation, and it happens before any scan.
3. **Malformed input degrades, never escalates.** Any parse failure —
   malformed YAML, non-UTF-8 bytes, empty files, absurd nesting — becomes a
   warning plus a LOW R0 finding. One bad file never aborts a scan (tested in
   `tests/test_edge_cases.py`).
4. **Detected secrets are redacted.** When R5 flags a plaintext
   credential-shaped value, the value never appears in any output format —
   evidence strings carry only length and entropy metadata. Redaction is
   tested against every emitter.
5. **Deterministic output.** Same input tree → byte-identical
   JSON/HTML/SARIF/Markdown (the single top-level timestamp excepted), so
   reports are diffable and a tampered rerun is detectable.
6. **Suppressions are never silent.** Inline `pipeward: ignore` comments
   remove a finding from the findings list, but the suppression itself is
   reported (file, line, rule) in every output format. Baselined findings are
   listed too. An attacker who quietly suppresses a finding leaves a visible
   trace.
7. **Autofix never makes a file worse.** `pipeward fix` changes only
   GitHub-family workflow files, edits lines in place, and writes only with
   `--write`. Each fix is verified by parsing and re-scanning the result. The
   fix must remove its finding, keep the job count, and introduce no new
   check kind; otherwise it is rolled back. Files are written as UTF-8 to
   their original path. Symlinked and oversized files are skipped, as in a
   scan.

## Denial-of-service hardening (parser)

Because pipeline files come from untrusted repositories, the parser is
hardened against a malicious file trying to hang or exhaust a scan — important
when Pipeward runs as a CI gate on pull-request content:

- **YAML alias bombs ("billion laughs").** ruamel's round-trip loader keeps
  aliases as shared references, so a bomb parses instantly but explodes when
  traversed (e.g. `str()` on an env value). After loading, any alias-bearing
  document is walked with a hard node budget (`MAX_YAML_NODES`, 2,000,000) that
  short-circuits, so a bomb is refused in bounded time (~0.6 s) regardless of
  its nominal expansion (10⁸–10¹³ nodes), while legitimate anchor reuse —
  dozens of jobs sharing a `<<: *default` merge — is unaffected. Regression:
  `tests/test_security.py`.
- **Oversized files.** Files larger than `MAX_FILE_BYTES` (2 MB — orders of
  magnitude above any real pipeline file) are skipped with a LOW finding rather
  than read into memory, bounding parse time, regex work, and memory.
- **Deep nesting.** ruamel raises on excessive recursion; the engine catches it
  and degrades the file to a LOW finding instead of crashing.
- **Regex and per-finding work.** Detection patterns avoid nested quantifiers
  (no catastrophic backtracking). Evidence is capped at 300 characters per
  finding and identical findings collapse into one, so a line repeating one
  expression 20,000 times scans in seconds instead of minutes (it was
  quadratic before v0.2.0). Shell-quoting analysis is a single linear pass.
  Regression: `tests/test_security_hardening.py`.

## Output injection

Everything a report says about a file (job and step names, evidence, paths)
comes from that file, which a pull request controls.

- **Terminal and log escapes.** C0/C1 control characters (ESC, BEL, CSI/OSC
  sequences), DEL, zero-width characters and Unicode bidirectional overrides
  ("Trojan Source") are replaced by visible escapes such as `\x1b` and
  `\u202e` before any output is produced. A hostile job name cannot recolor or
  clear the console, spoof CI log lines, or make displayed text differ from
  what it is.
- **HTML.** All content is HTML-escaped, and the report carries a strict CSP
  (below).
- **Markdown** (job summaries, PR comments). Prose is HTML-escaped and
  Markdown syntax (`` ` * _ [ ] ! | ~ # \ ``) is backslash-escaped, and code
  spans cannot be broken out of. A hostile name cannot inject a tracking image,
  a link or raw HTML into a job summary.
- **GitHub annotations.** `%`, CR and LF are encoded as the workflow-command
  syntax requires, so a payload cannot start its own `::error::` or
  `::add-mask::` line.

Regression: `tests/test_security_hardening.py` runs a workflow stuffed with
all of these payloads through every output format and the console.

## Confidentiality & integrity of the scan

- **Symlinks are not followed.** A pipeline file that is a symlink is skipped,
  not read — a malicious repo cannot use `.gitlab-ci.yml → /etc/passwd` to make
  Pipeward read an arbitrary host file into its report. `os.walk` does not
  descend into symlinked directories either. A symlinked `.pipeward.yml` is
  refused. Regression: `tests/test_security.py`, `tests/test_security_hardening.py`.
- **Config paths stay inside the repository.** `out:` and `baseline:` in a
  config file must be relative paths inside the config file's directory; an
  absolute path or `..` escape is a configuration error (exit 2). A scanned
  repository cannot make Pipeward read or write elsewhere on the host. Paths
  given on the command line are trusted, since the operator typed them.
- **Never executes content, never opens a socket.** A test patches
  `subprocess`, `os.system` and `socket` to fail, then scans a repository whose
  every pipeline would create a marker file if run, and writes all report
  formats. Nothing runs and no file appears.
- **Report is derived from hostile input, but inert.** Evidence strings
  originate in scanned files. The HTML emitter escapes *all* interpolated
  content (`html.escape(quote=True)`), and — as defense-in-depth — the report
  carries a strict `Content-Security-Policy` (`default-src 'none'; style-src
  'unsafe-inline'`) so no script can execute and no network request can be made
  even if an escaping bug ever slipped through. The report is fully
  self-contained, so the CSP never affects rendering. Regression:
  `tests/test_security.py`.

## Evasion: what a pull request could try

- **Hiding a workflow with `.gitignore`.** `.gitignore` is honored (with `!`
  negation, as git does), except for pipeline files in their canonical
  locations (`.github/workflows/`, `.forgejo/`, `.gitea/`, `.gitlab-ci.yml`,
  `Jenkinsfile*`, `azure-pipelines*.yml`, `.azure-pipelines/`). CI runs a
  committed file whether or not it is ignored, so ignoring one cannot hide it.
- **Duplicate YAML keys.** A harmless `script:` followed by a malicious
  duplicate `script:` is analyzed the way GitLab and Azure run it: the last
  value wins. Each duplicate is listed in the report's notes. Several `<<:`
  merge keys in one mapping are applied in order, as GitLab does.
- **Splitting a pipeline across files.** GitLab `include: local:` files
  (including globs and nested includes, up to GitLab's limit of 150) are
  scanned with the including file's `workflow:` rules. Paths with `..` or CI
  variables are not followed.

## Configuration is attacker-editable

When Pipeward gates a pull request from the PR's own checkout, the PR
author controls `.pipeward.yml`, the baseline file and inline suppression
comments, so they could `disable:` a check or baseline their own finding.

- Every suppression, disabled check and baselined finding is **reported**, not
  hidden. Review changes to `.pipeward.yml` and the baseline like code, for
  example by listing them in `CODEOWNERS`.
- For a gate that PR content cannot weaken, run with `--no-config` and pass
  options on the command line from a workflow file on the protected branch.
  The GitHub Action does this with `config: none`, or `config: <path>` for a
  file checked out from the base branch. An end-to-end test shows a PR config
  that disables every rule silences the default gate, and `config: none`
  restores it.
- The config loader rejects unknown keys and wrong types (exit code 2) instead
  of silently ignoring them, so a typo cannot disable gating by accident.

## The GitHub Action

`action.yml` is itself scanned by Pipeward in CI. All inputs reach shell
steps through `env:` and quoted variables, never `${{ }}` in `run:`. All
actions it uses are SHA-pinned. It needs `contents: read`, plus
`security-events: write` only when SARIF upload is enabled. The Markdown
report it appends to the job summary is escaped as described above. Python
runs isolated (`-I`), so a `pip.py` or `json.py` in the checkout is not
imported. The Action stops at any exit code above 1, so it never shows a
report that came with the project.

## Files Pipeward writes

A project can contain a link at the path of a report or baseline, or a link in
place of the output folder. Writing through it would overwrite a file outside
the project. Pipeward refuses such a link and exits with code 2.

## Pipeward's own supply chain

- One runtime dependency (ruamel.yaml). CI runs `pip-audit` on the dependency
  tree, `bandit` on the source, and CodeQL on every push.
- Every action in Pipeward's workflows is SHA-pinned; Dependabot proposes
  updates for pip, GitHub Actions and the Docker base image.
- The Docker image's base is pinned by digest and the image runs as an
  unprivileged user (uid 10001).
- Releases are published to PyPI with trusted publishing (OIDC), no stored
  token (see `RELEASING.md`).

## Residual risks

- **YAML parser attack surface.** ruamel.yaml still processes hostile input; it
  is the project's one runtime dependency, version-bounded in `pyproject.toml`,
  and chosen over unsafe loaders (no `!!python/object` construction — the
  round-trip loader rejects arbitrary tags, so YAML cannot execute code). The
  node-budget and size caps above bound its resource use.
- **Findings are advice.** Pipeward output gates merges; a wrong LOW/clean
  verdict is possible (see Limitations in README). It is one layer, not an
  authorization system.
- **Markdown renderers differ.** The Markdown report escapes HTML and Markdown
  syntax, which covers GitHub, GitLab and CommonMark renderers. For an
  arbitrary renderer, prefer the HTML report, which is also CSP-protected.

## Fixture policy

The repository's own test fixtures are deliberately vulnerable but inert:
echo-only payloads, `example.com` URLs, fake-marked secret-shaped strings.
An automated guard (`tests/test_inertness.py`) fails the build if a fixture
ever contains a functional exploit shape, a real-looking credential, or a
non-inert URL.
