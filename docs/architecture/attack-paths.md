# Attack paths

A finding says *what is wrong*. An **attack path** says *what an attacker
gets*: the chain from an outsider's action, through the vulnerable step, to a
capability worth stealing.

```text
[CRITICAL] artifact poisoning: 'build.yml' -> 'deploy.yml' -> secrets
  entry       An outsider opens a pull request, running 'Build' on their code   build.yml:3
  foothold    Attacker-built output is uploaded as an artifact (job 'build')     build.yml:14
  pivot       Privileged workflow_run job 'deploy' downloads that artifact       deploy.yml:13
  pivot       …and then runs step 'step[1]' in the same workspace                deploy.yml:18
  capability  Reads secrets: FAKE_DEPLOY_TOKEN                                   deploy.yml:18
```

Attack paths are built after the rules run, from the findings plus the
normalized model. They appear in every output format:

- the console summary shows the top path;
- the HTML report renders chain cards;
- Markdown has an *Attack paths* section;
- JSON has an `attack_paths` array, with the job and the cloud roles it logs in to. Other tools can continue
  the path from there. [Permtrail](https://github.com/mk12002/permtrail) reads it and follows the role into a
  Kubernetes cluster and the AWS account;
- SARIF has one result per path under the `attack-path` rule, with the hops as
  `codeFlows`, so code scanning shows the steps in order.

`--fail-on-attack-path` (and the Action's `fail-on-attack-path` input) fails
the gate if any path exists.

## The parts of a path

| Hop | Meaning |
|---|---|
| **entry** | The untrusted trigger that reaches the job, such as `pull_request_target`, `issue_comment`, a merge request or an Azure PR build. Privileged triggers are preferred when several reach the job. For a reusable workflow or composite action, the entry is the **caller's** trigger, in the caller's file. |
| **foothold** | A MEDIUM-or-higher-confidence `pwn-request` or injection finding (`expression-injection`, `indirect-injection`, `env-injection`, `script-injection`, `variable-injection`, `groovy-interpolation`, `macro-injection`, `input-injection`, `agent-prompt-injection`, `agent-output-injection`) in that job. |
| **pivot** | For cross-workflow chains: the privileged job that consumes attacker-built output. |
| **capability** | What the job can reach. |

These capabilities are recognized:

| Capability | Detected from | Strong |
|---|---|---|
| `secrets` | `secrets.NAME`, `toJSON(secrets)`, `secrets[...]`; on GitLab, Jenkins and Azure: credential-named variables and `credentials()` | yes |
| `write-token` | `write-all`, explicit write scopes, or no `permissions:` (the default token) in a top-level workflow | yes |
| `oidc` | `id-token: write` | yes |
| `publish` | package uploads, releases, registry pushes, publish actions | yes |
| `runner` | a self-hosted runner or agent pool, where an attacker can persist | no |
| `cache` | `cache-mode: write` or `write-only` in an attacker-reachable job (GitHub gives outsiders' runs a read-only cache otherwise); on Forgejo and Gitea, any cache step | no |

A path is **CRITICAL** when it reaches a strong capability and the job
either is attacker-reachable or holds secrets. Otherwise it is **HIGH**. Its
confidence is the lowest confidence among its footholds. A job with a foothold but no capability produces no path: the
finding stands on its own.

The impact names what the token can really do: with `issues: write` alone it can
change issues, not push code.

### AI agents

An agent that may run any command reaches everything the job holds. An agent with
a short tool list has no shell with which to read a secret, so its path shows only
the write token, at HIGH instead of CRITICAL.

### Fork pull requests

On GitHub (`pull_request`) and Azure (PR validation builds), a pull request
from a fork runs with **no secrets and a read-only token**. When the only
entry to a job is such a non-privileged trigger, Pipeward keeps only the
`runner` capability. An injection there can still take over a self-hosted
runner, but it cannot steal secrets. Same-repository pull requests do get
secrets, but their authors already have write access.

## Cross-file paths

The engine links files before the rules run, so paths cross file boundaries:

- **Reusable workflows and composite actions.** When a workflow calls a local
  reusable workflow (`uses: ./.github/workflows/x.yml`) or composite action
  (`uses: ./.github/actions/y`), the callee *inherits* the caller's untrusted
  triggers, privileged only if the calling job is unguarded. Inputs passed
  tainted values become **tainted inputs**, so an `inputs.title` sink inside
  the callee is reported as `indirect-injection` and the path's entry points
  back to the caller. Linking repeats until nothing changes (at most six
  rounds), so chains of calls are followed. `-v` shows the links as
  `linked:` notes.
- **`workflow_run` artifact chains.** A `pull_request` workflow that uploads
  an artifact, together with a `workflow_run` workflow that lists it in
  `workflows:` and then downloads that run's artifact (`run-id`, `gh run
  download`, `dawidd6/action-download-artifact`, github-script artifact APIs)
  and runs a step, gives a path of the form *outsider's PR build → artifact →
  privileged job → capability*.

Remote reusable workflows and actions (`owner/repo/...@ref`) are not fetched,
because scans stay offline. Their inputs are treated as sinks only through
the known tainted action outputs.

## Identity

Each path has a stable id (`AP-` plus a hash of its title and hops) and lists
the fingerprints of the findings it is built on, so tools can relate it to
individual findings and baselines.
