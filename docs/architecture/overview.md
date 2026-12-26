# Architecture

A scan runs in seven stages:

**discover → parse → link → rules → risk → attack paths → emit**

The central piece is the *normalized model*. Every platform parser converts its
format into one shared structure, so detection rules are written once and apply
to every platform.

![Architecture](../images/architecture.svg)

## The normalized model (parse once, rule once)

Without it, each rule would be reimplemented per platform:
O(rules × platforms). Instead every parser emits:

```
Pipeline(platform, flavor, triggers[], permissions, env, jobs[], includes[],
         inputs, tainted_inputs, capabilities, fidelity)
  Job(name, permissions, condition, needs, outputs, steps[], images[], runs_on,
      events, guard, reachable_from_untrusted)
    Step(name, id, uses, run, env, with_, shell, condition, line, key_path, ...)
  Trigger(event, untrusted_privileged, untrusted_input, qualifiers)
  IncludeRef(kind, target, ref, line)   # GitLab includes, Jenkins libraries,
                                        # Azure repository resources
```

`flavor` separates a workflow from a `reusable-workflow` or `composite-action`.
Rules run on this model. Adding a platform is one parser, and every rule then
applies to it. Adding a check is one function, and it applies to every
platform. That makes the cost O(rules + platforms).

| Platform | Parser | Files |
|---|---|---|
| GitHub Actions | `github_actions.py` | `.github/workflows/*.y*ml`, `action.y*ml` anywhere |
| Forgejo / Gitea Actions | `github_actions.py` (same dialect) | `.forgejo/workflows/`, `.gitea/workflows/` |
| GitLab CI | `gitlab_ci.py` | `.gitlab-ci.yml`, plus every file it pulls in with `include: local:` (globs and nested includes) |
| Jenkins | `jenkins.py` (structural, never evaluated) | `Jenkinsfile*` |
| Azure Pipelines | `azure_pipelines.py` | `azure-pipelines*.yml`, `.azure-pipelines/*.yml`, and YAML in pipeline directories (`pipelines/`, `azure-pipelines/`, `.azuredevops/`, `.pipelines/`…) whose content is Azure syntax (`- task: X@1`, `vmImage:`, `- job:`, `$(Build.…)`…) |

## Module layout (src layout)

```
src/pipeward/
  core/       models.py · engine.py · taint.py · agents.py · risk.py · attack_paths.py
              config.py · baseline.py
  platforms/  base.py · github_actions.py · gitlab_ci.py · jenkins.py
              azure_pipelines.py
  rules/      triggers R1 · injection R2 · pinning R3 · permissions R4
              secrets R5 · integrity R6 · conditions R7
              agents R8 · advisories R3 · catalog.py · common.py
  emitters/   json · html · sarif · md · github (annotations) · codequality
  fix.py · cli.py · logging_config.py · py.typed
```

Dependencies point **inward**. `core/models` depends on nothing internal.
Parsers, rules and emitters depend on `core`. The engine and the CLI connect
them.

## The stages

1. **Discover.** Walk the tree, skipping `.git`, `.gitignore` matches (git
   semantics: `!` negation, last match wins, no re-inclusion under an excluded
   directory) and `exclude:` globs. Pipeline files in their canonical
   locations are always scanned, because CI runs a committed file even when
   `.gitignore` lists it. Symlinked files are not read, and symlinked
   directories are not entered.
2. **Parse.** Each file goes to the first platform that claims it by path, or
   whose content check accepts it (Azure's free-form file names). GitLab
   `include: local:` files are then parsed with the including file's
   `workflow:` rules. Duplicate keys keep the last value, as GitLab and Azure
   do, and are reported. Size, decoding, alias-bomb and nesting guards turn
   hostile input into a LOW `parse-error`, never a crash. Control characters
   in everything a report will show are neutralized before any output.
3. **Link.** Local reusable workflows and composite actions get the
   untrusted triggers of their callers (inherited; privileged only if the
   calling job is unguarded) and **tainted inputs** where a caller passes
   attacker data. This repeats until nothing changes (at most 6 rounds).
   Then per-job reachability is resolved from triggers, `if:` event filters
   and guards, propagated through `needs:`.
4. **Rules.** R1–R8 run on every pipeline. Disabled rules and checks are
   skipped, and inline suppressions are applied and recorded.
5. **Risk.** Escalation, priority, corroboration, baseline split, per-file
   scores, repository score and grade (see below).
6. **Attack paths.** Footholds are linked to capabilities within a job,
   across inherited calls, and through `workflow_run` artifact chains. See
   [Attack paths](attack-paths.md).
7. **Emit.** Every emitter is a pure function of the `Report`.

## Taint

`core/taint.py` holds curated lists of untrusted sources per platform:

- **GitHub:** PR and issue titles and bodies, comments, branch names, commit
  messages, `workflow_run.display_title`, …
- **GitLab:** MR variables.
- **Jenkins:** `CHANGE_*` and `params.*`.
- **Azure:** predefined variables such as `Build.SourceVersionMessage`.

On GitHub, `github_propagation()` walks jobs in dependency order and follows
values through:

- `env:` at workflow, job and step level;
- `echo "k=$v" >> $GITHUB_ENV` / `$GITHUB_OUTPUT`;
- `steps.<id>.outputs.*` and `needs.<job>.outputs.*`;
- known tainted action outputs (e.g. `tj-actions/changed-files`);
- the inputs of local reusable workflows and composite actions.

A sink reached only through such an intermediate value is an
`indirect-injection`.

## The risk model: trigger-context escalation

A finding inside a job an attacker can reach (`reachable_from_untrusted`) is
escalated one severity level. The same expression injection is HIGH/P1 on a
`push` trigger and CRITICAL/P0 under `pull_request_target`. This is what makes
Pipeward a risk ranker rather than a per-line linter, and it reserves the
merge-blocking P0 bucket for criticals that are actually reachable.

Priority P0–P3 is a deterministic function of severity, confidence,
reachability and corroboration. The score formula is printed on every report:

```
file score  = max(0, 100 − Σ over (check, priority) groups of w · min(2, 1 + (n−1)/4))
              w = 50 (P0) · 20 (P1) · 5 (P2) · 1 (P3);  n = findings in the group
repo score  = the weakest file's score
grade       = A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F
```

The *distinct* problems in a file set its score: repeats of one check count at
a quarter weight, capped at double. One exploitable workflow is enough to
compromise a repository, so the repository gets its weakest file's score and
does not saturate just because a monorepo has many files. INFO and baselined
findings are not counted.

## Identity and determinism

- **Fingerprints.** Each finding has a stable fingerprint: a hash of rule,
  check, file, job, key path and normalized evidence, *without* the line
  number. It drives baselines and SARIF `partialFingerprints`.
- **Attack-path ids.** Each attack path has an `AP-` id derived from its hops.
- **Determinism.** Output is byte-identical for the same input. Only the
  top-level timestamp differs, and the `now` argument to `scan()` pins it.

## Guarantees

- Static only: pipeline content is never executed.
- Offline: no network access at scan time.
- Deterministic output.
- Warn and continue: one bad file never aborts a scan.
- Hardened against alias bombs, oversized files, symlink traversal and report
  XSS.
- Autofixes are verified by re-scanning.

See the [threat model](../threat-model/overview.md).
