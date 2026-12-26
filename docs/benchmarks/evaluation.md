# Real-world evaluation

Pipeward is tested on the pipelines of well-known open-source projects, not
only on its own fixtures. The goals: prove it works on real code at real scale
on every CI system it supports, measure speed and robustness, and find false
positives before users do. Every number on this page is reproducible with one
command.

**Responsible-use note.** Nothing here claims any project is exploitable.
Findings on real repositories are *pattern observations at a stated
confidence*. No exploit was written, run or attempted, and scans make no
network access. This page gives per-project totals but never points at a
specific exploitable workflow; see [Responsible disclosure](#responsible-disclosure).

## 0.3.0 evaluation (December 2026)

### Dataset

30 projects across **all six supported CI systems**, each pinned to an exact
commit so the run is repeatable: 14 GitHub Actions projects (pytorch, next.js,
react, grafana, terraform, node, cpython, home-assistant…), 5 GitLab CI projects
on gitlab.com, gitlab.gnome.org and gitlab.freedesktop.org, 4 Jenkins projects,
4 Azure Pipelines projects (vscode, dotnet/runtime, terminal…), and 3
Forgejo/Gitea projects on Codeberg, code.forgejo.org and gitea.com. The
corpus, with commit SHAs, is the `CORPUS` list in
[`scripts/realworld_eval.py`](https://github.com/mk12002/pipeward/blob/main/scripts/realworld_eval.py).

### Results

**30 projects · 1041 pipeline files · 13.6 s total scan time · 2 files not parseable · 8 attack paths**

| Project | CI system | Files | P0 | P1 | P2 | P3 | Grade | Scan time |
|---|---|--:|--:|--:|--:|--:|:-:|--:|
| [home-assistant/core](https://github.com/home-assistant/core) | github | 23 | 5 | 26 | 4 | 15 | F | 1.12 s |
| [nodejs/node](https://github.com/nodejs/node) | github | 50 | 1 | 21 | 1 | 13 | F | 0.42 s |
| [python/cpython](https://github.com/python/cpython) | github | 28 | 0 | 2 | 0 | 12 | C | 0.23 s |
| [fastapi/fastapi](https://github.com/fastapi/fastapi) | github | 18 | 2 | 13 | 0 | 1 | F | 0.14 s |
| [ultralytics/ultralytics](https://github.com/ultralytics/ultralytics) | github | 13 | 4 | 62 | 29 | 12 | F | 0.18 s |
| [actions/runner](https://github.com/actions/runner) | github | 13 | 0 | 10 | 58 | 13 | F | 0.12 s |
| [rust-lang/rust](https://github.com/rust-lang/rust) | github | 3 | 0 | 0 | 1 | 5 | A | 0.04 s |
| [TanStack/query](https://github.com/TanStack/query) | github | 4 | 0 | 0 | 1 | 0 | A | 0.02 s |
| [pallets/flask](https://github.com/pallets/flask) | github | 5 | 1 | 0 | 1 | 0 | D | 0.02 s |
| [pytorch/pytorch](https://github.com/pytorch/pytorch) | github | 190 | 18 | 232 | 308 | 241 | F | 2.92 s |
| [vercel/next.js](https://github.com/vercel/next.js) | github | 41 | 2 | 14 | 51 | 8 | F | 0.47 s |
| [facebook/react](https://github.com/facebook/react) | github | 26 | 4 | 35 | 170 | 47 | F | 0.30 s |
| [grafana/grafana](https://github.com/grafana/grafana) | github | 125 | 13 | 126 | 183 | 34 | F | 1.23 s |
| [hashicorp/terraform](https://github.com/hashicorp/terraform) | github | 13 | 1 | 4 | 1 | 10 | F | 0.10 s |
| [gitlab-org/gitlab-runner](https://gitlab.com/gitlab-org/gitlab-runner) | gitlab | 17 | 0 | 0 | 7 | 9 | A | 0.17 s |
| [inkscape/inkscape](https://gitlab.com/inkscape/inkscape) | gitlab | 1 | 0 | 8 | 11 | 0 | D | 0.04 s |
| [fdroid/fdroidserver](https://gitlab.com/fdroid/fdroidserver) | gitlab | 1 | 0 | 1 | 21 | 13 | C | 0.07 s |
| [GNOME/gtk](https://gitlab.gnome.org/GNOME/gtk) | gitlab | 1 | 0 | 1 | 6 | 3 | C | 0.04 s |
| [freedesktop/mesa](https://gitlab.freedesktop.org/mesa/mesa) | gitlab | 2 | 0 | 0 | 2 | 0 | A | 0.03 s |
| [jenkinsci/jenkins](https://github.com/jenkinsci/jenkins) | jenkins | 8 | 0 | 5 | 1 | 8 | C | 0.04 s |
| [jenkinsci/pipeline-examples](https://github.com/jenkinsci/pipeline-examples) | jenkins | 4 | 0 | 0 | 0 | 1 | none | 0.00 s |
| [apache/kafka](https://github.com/apache/kafka) | jenkins | 26 | 2 | 31 | 55 | 4 | F | 0.18 s |
| [apache/maven](https://github.com/apache/maven) | jenkins | 9 | 2 | 7 | 3 | 0 | F | 0.09 s |
| [microsoft/azure-pipelines-yaml](https://github.com/microsoft/azure-pipelines-yaml) | azure | 2 | 0 | 2 | 0 | 0 | C | 0.01 s |
| [microsoft/vscode](https://github.com/microsoft/vscode) | azure | 127 | 0 | 9 | 16 | 11 | D | 2.20 s |
| [dotnet/runtime](https://github.com/dotnet/runtime) | azure | 211 | 1 | 17 | 31 | 5 | F | 2.87 s |
| [microsoft/terminal](https://github.com/microsoft/terminal) | azure | 40 | 0 | 5 | 2 | 13 | none | 0.32 s |
| [forgejo/forgejo](https://codeberg.org/forgejo/forgejo) | forgejo | 21 | 0 | 20 | 41 | 43 | F | 0.14 s |
| [forgejo/runner](https://code.forgejo.org/forgejo/runner) | forgejo | 13 | 0 | 14 | 30 | 20 | F | 0.09 s |
| [gitea/act_runner](https://gitea.com/gitea/act_runner) | gitea | 6 | 0 | 0 | 6 | 6 | B | 0.04 s |
| **Total** | | **1041** | **56** | **665** | **1040** | **547** | | **13.6 s** |

| CI system | Files scanned | Findings |
|---|--:|--:|
| azure | 318 | 34 |
| forgejo | 29 | 165 |
| gitea | 5 | 12 |
| github | 662 | 2016 |
| gitlab | 21 | 80 |
| jenkins | 6 | 1 |

The grade is the weakest file's grade (one exploitable workflow is enough).
"Files not parseable" are two files that are not valid YAML or Groovy pipelines
(an unquoted `**/*.trx` glob that Azure's lenient parser accepts, and a Jenkins
shared-library helper with no pipeline block). Each became a LOW `parse-error`
note, as designed; no scan crashed. A project with an unread file gets no grade.

**Against 0.2.0, on the same commits:** 2,308 findings instead of 2,666, and 56 P0
instead of 67. Nearly all of the difference is GitHub's new `actions.lock`: three of
the projects use it, and 0.3.0 no longer calls their locked actions unpinned. One
grade fell, from A to D, because an advisory for a release action it uses was
published in the meantime.

**Speed.** 1,041 files in 13.6 s of scan time, including 211 Azure files from
dotnet/runtime in 2.9 s. The slowest project took under 3 s.

### What the evaluation changed in Pipeward

The first run of this corpus exposed coverage gaps and false-positive
classes. Each was fixed, and each has a regression test in
[`tests/test_realworld_regressions.py`](https://github.com/mk12002/pipeward/blob/main/tests/test_realworld_regressions.py)
that reproduces the real shape with inert content.

**Coverage (false negatives):**

| Gap | Seen in | Fix | Effect |
|---|---|---|---|
| `.gitignore` negation (`!.github`) was ignored, so `.*` hid every workflow | nodejs/node | Real gitignore semantics; canonical CI files are never hidden | node: 0 → 50 files |
| GitLab `include: local:` files were not scanned | gitlab-org/gitlab-runner | Follow local includes (globs, nesting), inheriting `workflow:` rules | gitlab-runner: 1 → 17 files |
| Azure pipelines outside `azure-pipelines*.yml` were not found | vscode, dotnet/runtime, terminal | YAML in pipeline directories is scanned when its content is Azure syntax | Azure: 4 → 318 files |
| Duplicate keys made the file unparseable | inkscape | Last value wins, as GitLab does; duplicates are reported | parse failure → scanned |
| Several `<<:` merge keys in one job were refused | fdroidserver | Merges applied in order, as GitLab does | parse failure → scanned |

**Precision (false positives):**

| Pattern | Seen in | Fix |
|---|---|---|
| `echo "$PASSWORD" \| docker login --password-stdin` reported as an echoed secret | gitlab-runner | A piped or redirected echo never reaches the log |
| `[[ $CI_COMMIT_REF_NAME =~ … ]]` reported as injection | gitlab-runner | No word splitting inside `[[ ]]` |
| `image: $VAR` reported as a `:latest` image | gitlab-runner | Variables defined in the file are resolved; unknown ones are not judged |
| `git show <head_sha>` treated as checking out PR code | react | Only commands that bring code into the workspace count |
| paths-filter's `true`/`false` outputs treated as attacker text | terraform | Only the `*_files` outputs are tainted |
| `pool: server` (agentless) reported as a self-hosted runner | dotnet/runtime | Agentless and hosted pools excluded |
| `ARTIFACT_NAME`, `ClientId`, vault-path mappings flagged as secrets | vscode, dotnet, grafana | Identifier-shaped names and multi-line values skipped (PEM private keys added) |
| Artifacts extracted to `runner.temp` counted as workspace poisoning | next.js, grafana | Out-of-workspace downloads are data (LOW), not an attack path |
| Artifacts built by `pull_request_target` base code counted as attacker-built | pytorch | Only `pull_request` builds, or a PR checkout before the upload, count |
| Secrets + OIDC in one job corroborated each other into P0 | grafana, forgejo | Corroboration needs a foothold, not only exposures |

Measured on this corpus with 0.2.0: the coverage fixes raised the files scanned from 657
to 1,041, and the precision fixes (including the hunt below) took P0 findings
from 83 to 67 and attack paths from 15 to 8.

### A wider hunt: 9,162 popular repositories

To look for false positives beyond the pinned corpus, Pipeward scanned the
`.github/` directories of **9,162 popular public GitHub repositories**
(**67,258 workflow files**), found through the GitHub search API across star
ranges and languages. The scan is static analysis of the YAML only — the
clones are sparse and blob-less, limited to pipeline directories, with
symlinks and hooks disabled; nothing from any repository is ever executed.
**1,796 repositories produced a P0/P1 signal**, 73
had a HIGH-confidence attack path and 11 a HIGH expression-injection finding. The
highest-ranked results were reviewed by hand against the workflow source.

The hunt had two outcomes. First, it was a precision exercise: most
HIGH-looking results were protected in ways Pipeward did not yet recognize, so
each became a **false-positive class — nineteen in all**, every one now fixed
and pinned by `tests/test_hunt_regressions.py` (31 regression tests). The last
four came from re-verifying the candidate findings a second time: results that
scored HIGH but give an outside attacker little or nothing.

Second, and unlike the earlier 943-repository pass, the wider hunt did surface
a **small number of genuine, outsider-exploitable expression-injection
findings** in third-party projects — attacker-controlled text (an issue title,
a PR title, a comment body) flowing unquoted into a script
step in a privileged workflow. Following
**responsible-disclosure practice, no project is named here and no detail is
given**: each goes privately to the affected maintainers first,
and will stay unnamed until it is fixed or 90 days have passed. These are the
findings Pipeward is designed to catch, found by the same ranking that keeps
the false-positive classes below at HIGH no longer.

| False-positive shape | Fix |
|---|---|
| A boolean, id, SHA or number under an untrusted subtree (`pull_request.head.repo.fork`, `head.sha`, `pull_requests[0].number`) treated as injectable | Typed leaves are not sources; account and repository names (restricted to `[A-Za-z0-9._-]`) are not either |
| `${{ toJSON(x) }}` as a bare JavaScript value in `github-script` | A JSON literal is inert JavaScript; inside quotes or a template literal it is still flagged |
| `ref: ${{ github.event.pull_request.head.sha }}` under `issue_comment` | That payload does not exist on the event; the checkout falls back to the default branch |
| `git fetch refs/pull/N/head:refs/pr/head` read only as git objects | A fetch with no working-tree command anywhere in the job is not a checkout (`git merge-base` is not `git merge`) |
| A fork guard inside an OR whose other branch runs only on a trusted event (`merge_group` OR `pull_request_target` AND same-repo) | Each branch is judged against the workflow's real triggers |
| `if: github.event.workflow_run.event == 'push'` | Recognized as a guard: forks cannot push |
| An attack path through a job gated to `OWNER`/`MEMBER`/`COLLABORATOR` | Guarded jobs give LOW-confidence, insider-only paths |
| Label-gated (`ok-to-test`) and `environment:`-gated jobs | Recognized as approval gates (also through `needs:`): MEDIUM confidence, still reported because of label TOCTOU and unverifiable environment rules |
| PR code checked out into a subdirectory that no later step uses | MEDIUM confidence with a note; still HIGH if any later step runs from or references it |
| A URL field under an untrusted subtree (`clone_url`, `html_url`, `git_url`, `ssh_url`, `svn_url`) treated as injectable | GitHub-assigned URL fields are not attacker-controlled free text; they are not sources |
| A job disabled by `if: false` / `${{ false }}` still contributing an attack path | A constant-false job is unreachable; its findings are marked not-reachable and raise no path |
| An interpolation inside a **quoted** heredoc body (`<<'EOF'` / `<<"EOF"` / `<<\EOF`) flagged as a shell sink | A quoted delimiter disables expansion, so the body is inert; an unquoted delimiter is still flagged |
| An expression whose whole value is a comparison or boolean (`contains(title,'x')`, `head_ref == 'main'`) or a literal-only ternary (`cond && 'a' \|\| 'b'`) treated as injectable | Such an expression can only evaluate to a bounded value, never attacker text, so it is not a source; `format(...)` is still flagged |
| A `workflow_run` trigger whose named upstream workflows are all in-repo and none has an untrusted trigger treated as attacker-reachable | Demoted to trusted: a `workflow_run` is only as untrusted as the workflows that can start it; unknown upstreams stay untrusted |
| `github.event.head_commit.*` / `github.event.commits` reached via a job's other untrusted triggers | That payload exists only on `push` (which needs write access); if no untrusted event that reaches the job carries it, it is not outsider-reachable |
| `github.event.workflow_run.pull_requests` treated as attacker-controlled | Empty for fork pull requests (populated only for same-repo PRs, i.e. write access), so it is not outsider-controllable |
| `github.event.workflow_run.head_branch` under a `workflow_run` with an exact `branches:` filter | The filter pins `head_branch` to one of a few constant names, so it cannot also carry a payload (a glob filter does not pin it and stays flagged) |
| `pull_request_review` / `pull_request_review_comment` treated as privileged | GitHub gives fork PRs a read-only token and no secrets on these events, as on `pull_request`; only a self-hosted runner remains within reach |

Apart from the genuine findings now under private disclosure, the HIGH paths
that remain after the fixes are deliberate "read the PR as data with privileged
tooling" designs, which Pipeward correctly reports as the pattern and cannot
prove safe statically.

### A targeted sweep: the top repositories of ~135 well-known organizations

A further sweep narrowed the lens to the most-watched repositories of about 135
well-known organizations (cloud vendors, CNCF projects, major language and
framework teams). Pipeward scanned **4,257 of their repositories that have
workflows — 33,122 pipeline files — with zero scan errors**, and the
highest-ranked results were read by hand against the source.

The dominant outcome was confirmation on hard, real-world defensive code:
nearly every flagged privileged workflow was in fact correctly guarded, by
patterns Pipeward already models — an `environment:` approval gate for
untrusted authors, a first-step `gh api .../collaborators/<user>/permission`
check, a `workflow_run` chained only to a workflow whose `push` branches are
created by a copy-PR bot after maintainer approval, or a checkout that pulls in
only a data file and never runs fork code. Pipeward reported these at LOW/MEDIUM
with the reason, which is the correct behavior. The sweep surfaced one further
outsider-reachable expression injection (narrow trigger, `issues: write` blast
radius), handled under the same private-disclosure process above, and pointed at
a few additional guard shapes worth modeling in future.

### AI agent workflows

The 30 projects have few agents that strangers can start, and the R8 checks report
nothing there. So they were tried on the workflows that use agents most: 593
workflow files from nine projects that publish agents or run them, the agent workflows of 16
more popular repositories, and older versions of four triage workflows.

| | Result |
|---|---|
| Cline's triage workflow of December 2025, the one attacked in February 2026 | `agent-prompt-injection` and `agent-open-trigger` at P0, with a CRITICAL path to the job's secrets |
| Its first version, before every tool was allowed | P1 |
| Current workflows of the 23 projects | 12 findings, none P0: 8 at P1, 4 at P3 |
| Mention-only setups (`@claude`) with the action's own access check | silent, as intended |

All 12 were read by hand. Ten are as described: a stranger's issue reaches the
agent, and a short tool list or a sandbox limits the damage. Two are stricter than
the truth: a dispatcher script checks the author before it calls them, and
Pipeward does not follow such a check. The reading also found four gaps in the
first version of the checks; each is closed and has a test.

### Attack paths, reviewed by hand

Seven of the 8 paths are at **MEDIUM confidence or below**, one is HIGH. That is deliberate:
these patterns are structurally dangerous but have a static/runtime gap a tool
cannot close, so Pipeward surfaces them for a human to confirm rather than
asserting a vulnerability. Each of the 8 paths was then checked against the
source by hand:

| Verdict | Count | What it is | On confirmation |
|---|--:|---|---|
| Structurally real, **mitigated on review** | 4 | A `workflow_run` job downloads an artifact built by a fork's `pull_request` workflow while holding secrets or a write token (the artifact-poisoning shape). | In all four, the downloaded artifact is consumed as **validated data** or rendered by code from the **trusted default branch**, not executed. The content is a strict nix-store-path list (node), a GitHub-assigned integer PR number (kafka), a static site deployed to a preview URL but never run (fastapi), or a JSON file rendered by a trusted-branch script (react). Not currently exploitable; the MEDIUM confidence was doing its job. |
| Deliberate design with mitigations | 3 | A privileged job intentionally checks out PR code (an AI reviewer, an eval bot, a hardened review pipeline) and mitigates by resetting files, guards or a separate directory. | Mitigation present; not statically verifiable, so reported for a human. The HIGH one is the AI reviewer. |
| Over-approximation | 1 | A JSON-encoded file list interpolated into a github-script. JSON is a safe JavaScript literal, so this is likely not exploitable. | Reported at MEDIUM confidence. |

The honest headline: on this corpus Pipeward found **no confirmed-exploitable
attack path** — but every path it raised was a genuinely risky pattern worth a
human's eyes, and three of the four artifact chains are one refactor away from
exploitable (e.g. kafka's unquoted `PR_NUMBER=$PR_NUMBER python …` is safe only
because the artifact holds a GitHub-assigned integer today). This is the
intended behavior of such a finding: *verify this by hand*.

### Responsible disclosure

The 30-project pinned corpus above had no confirmed-exploitable path. The wider
9,162-repository hunt did surface a small number of genuine, outsider-exploitable
expression-injection findings, which is exactly why this page lists **totals
only and names no workflow**: each goes privately through the
affected project's security policy, and stays unnamed until it is fixed or 90
days have passed. The principle is the one we follow ourselves: **if you run
Pipeward on real projects and confirm an exploitable finding, report it
privately first** and give maintainers time to fix it before publishing. A
MEDIUM-confidence finding is a lead to verify, not a vulnerability to announce.

### Reproduce

```bash
pip install pipeward
git clone https://github.com/mk12002/pipeward && cd pipeward
python scripts/realworld_eval.py --workdir /tmp/pipeward-corpus
cat /tmp/pipeward-corpus/results.md
```

The script fetches only pipeline directories (sparse, blob-less clones at the
pinned commits) and scans with default settings. `--pin` re-pins the corpus to
each project's current default branch.

---

## 0.1.0 evaluation (July 2026, historical)

Pipeward 0.1.0 was run against pipeline files from **10 projects** to
validate robustness, calibration and output quality, and compared
head-to-head with [zizmor](https://docs.zizmor.sh) where the platforms
overlap. The scores in this section use the 0.1.0 formula.

### Dataset

| Project | Platform | Pipeline files |
|---|---|---|
| pallets/flask, pallets/click | GitHub Actions | 11 |
| tiangolo/fastapi | GitHub Actions | 22 |
| psf/requests | GitHub Actions | 8 |
| actions/runner | GitHub Actions | 13 |
| spring-projects/spring-petclinic | GitHub Actions | 3 |
| gitlab-org/gitlab-runner, gitlab-org/cli | GitLab CI | 4 |
| gitlab-com/.../common-ci-tasks | GitLab CI | 1 |
| jenkinsci/pipeline-examples | Jenkins | 4 |

**66 real pipeline files across all three platforms.**

### Robustness & performance

- **66 files scanned in ~1.4s. Zero crashes.** Real workflows include matrix
  jobs, reusable-workflow calls, anchors, multi-document YAML, and a
  deliberately-broken test fixture — all handled.
- **2 genuine parse failures** degraded to LOW `R0` findings, never crashes: a
  `.gitlab-ci.yml` test fixture with a duplicate key, and a Jenkins
  global-library Groovy file with no pipeline block. Both are correct calls.
- **Redaction held: 0 secret-value leaks** across JSON + HTML + SARIF +
  Markdown on the entire dataset.

### Calibration: the score ranking is sensible

Pipeward scored well-maintained projects high and problematic ones low,
with actionable findings driving every low score:

| Project | Score | Worst priority | Character of findings |
|---|---|---|---|
| gitlab-runner | 100 | — | clean |
| glab-cli, jenkins-examples | 99 | P3 | one low-confidence note each |
| flask, click | 95 | P2 | first-party pinning hygiene |
| requests, common-ci-tasks | 85 | P1/P2 | pinning + permissions hygiene |
| spring-petclinic | 27 | P1 | unverified downloads + broad permissions |
| actions/runner | 0 | P1 | third-party pinning + broad-write on release jobs |
| fastapi | 0 | P0 | secrets used in `workflow_run`-triggered jobs (P1 since 0.2.0) |

### Two calibration bugs this dataset caught (and we fixed)

Running on real data — not fixtures — is what surfaced these. Both fixes ship
in 0.1.0 with regression tests.

1. **Over-escalation of hygiene into P0.** Three `docker/*` actions pinned to
   version tags in `actions/runner`'s **manually-dispatched** image-publish job
   were corroborating up to **P0** (the merge-blocking bucket). P0 is meant for
   *attacker-reachable* criticals — hygiene on a trusted-trigger job shouldn't
   reach it. Fix: corroboration now floors at **P1** unless the job is
   untrusted-reachable. Result: `actions/runner` P0s went **6 → 0**, its worst
   is now a correct P1. (`test_corroboration_on_trusted_job_floors_at_p1_never_p0`)
2. **Plaintext-secret false positives.** High-entropy but structurally
   non-secret values — `platforms: linux/amd64,linux/arm64`, artifact `name:`
   fields, a `project-url:` — were flagged (correctly LOW/P3, but noisy). Fix:
   a non-secret-key denylist plus rejecting path/list/URL-shaped values.
   Result: plaintext-secret findings across the dataset went **9 → 0** with no
   loss of genuine detections. (`test_non_secret_keys_not_flagged_as_plaintext`)

Aggregate effect: dataset-wide priority mix improved from
`P0:9 P1:27 P2:72 P3:30` to **`P0:3 P1:33 P2:72 P3:21`** — the three remaining
P0s are a single genuinely-interesting true-positive class (below), not noise.

### The one P0 pattern class worth surfacing

In one project, three P0 findings flagged repository secrets used inside jobs
triggered by `workflow_run`, all at **MEDIUM confidence**. `workflow_run` fires after another workflow completes —
including workflows started by fork pull requests — so a secret-using job on
that trigger is exactly the context class Pipeward is built to elevate. This
is *not* a claim of exploitability: reachability depends on details static
analysis can't fully prove (hence MEDIUM confidence), and the pattern is one
the fastapi maintainers have already reviewed and suppressed for their own
scanner. Pipeward's trigger-context lens simply re-surfaces it for a human to
confirm — which is the intended behavior. (Since 0.2.0, secrets in such a job
are P1 unless a foothold is present too; see above.)

### Head-to-head vs zizmor 1.27.0 (same inputs, offline)

zizmor is the strongest GitHub-only comparison. Run config-free on identical
inputs:

| Project | zizmor | Pipeward | Notes |
|---|---|---|---|
| flask, click, requests | clean (inline `# zizmor: ignore` in repo) | 85–95, hygiene only | strong agreement |
| spring-petclinic | 22 findings (7 high, 6 medium) | 13 findings (0 P0, 2 P1) | both flag it; both agree it needs work |
| actions/runner | **230 findings** (66 high) | **81 findings** (0 P0, 10 P1) | philosophy divergence (below) |
| GitLab / Jenkins files | **"no audit was performed"** — unsupported | scanned all 8, scores 85–100 | **Pipeward-only capability** |

Three honest takeaways:

1. **Directional agreement.** Independently, both tools rank the same projects
   healthy vs. problematic. That Pipeward flags what zizmor flags (unpinned
   actions, missing/loose permissions on `actions/runner` and
   `spring-petclinic`) is corroboration that it catches real issues, not noise.
2. **Different calibration philosophy — by design.** zizmor is lint-style: its
   blanket policy makes *every* unpinned action (first-party included) an error,
   producing 230 findings / 66 "high" on `actions/runner`. Pipeward
   distinguishes first-party (P2 hygiene) from third-party (P1), reserves P0 for
   attacker-reachable criticals, and produces 81 findings / 0 P0. The 2026
   scanner-comparison study
   ([arXiv:2601.14455](https://arxiv.org/html/2601.14455v2)) documents exactly
   this spread across tools (e.g. 125 vs 3,620 findings on one corpus) and
   recommends layering complementary scanners — Pipeward is a
   priority-first, multi-platform layer, not a zizmor replacement.
3. **Platform breadth is a real, demonstrated gap.** zizmor (and actionlint)
   are GitHub-only; on the GitLab and Jenkins files here zizmor exits with *"no
   audit was performed."* Pipeward scanned all of them through the same rule
   set. For a shop running mixed CI, that is the deciding difference.

### Reproduce it

```bash
mkdir pc-eval && cd pc-eval
for r in pallets/flask pallets/click tiangolo/fastapi psf/requests \
         actions/runner spring-projects/spring-petclinic; do
  git clone --depth 1 "https://github.com/$r" "$(basename "$r")"
done
git clone --depth 1 https://gitlab.com/gitlab-org/gitlab-runner
git clone --depth 1 https://gitlab.com/gitlab-org/cli glab-cli
git clone --depth 1 https://github.com/jenkinsci/pipeline-examples

# scan each; well-maintained repos score high, problematic ones low
for d in */; do pipeward scan "$d" --format md --out "reports/$d" --quiet; done
```

Pipeward version at evaluation: 0.1.0. zizmor version: 1.27.0.
Third-party scan outputs are intentionally **not** committed to this repo.
