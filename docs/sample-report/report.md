## 🛡️ Pipeward — pipeline security report

**Score: 0/100 (grade F)** · P0: **17** · P1: **16** · P2: 4 · P3: 2 · files scanned: 13

<sub>target `tests/fixtures` · generated 2026-12-14T00:00:00+00:00 · pipeward v0.3.0 · file score = max(0, 100 - sum over each (check, priority) group of w * min(2, 1 + (n - 1)/4)) per pipeline file, w = 50/20/5/1 for P0/P1/P2/P3 and n = findings in the group (repeats count at quarter weight, at most double); repository score = the weakest file's score (an attacker needs one way in); INFO and baselined findings excluded; if a file could not be read, the score is at most 99 and there is no grade</sub>

### ⛓️ Attack paths (6)

- **CRITICAL** · `AP-1d073eb870` · artifact poisoning: 'build.yml' -&gt; 'deploy.yml' -&gt; secrets (MEDIUM confidence)
  - *entry* — An outsider opens a pull request, running 'Build' on their code (`chain/.github/workflows/build.yml:3`)
  - *foothold* — Attacker-built output is uploaded as an artifact (job 'build') (`chain/.github/workflows/build.yml:14`)
  - *pivot* — Privileged workflow\_run job 'deploy' downloads that artifact (`chain/.github/workflows/deploy.yml:13`)
  - *pivot* — …and then runs step 'step\[1\]' in the same workspace (`chain/.github/workflows/deploy.yml:18`)
  - *capability* — Reads secrets: FAKE\_DEPLOY\_TOKEN (`chain/.github/workflows/deploy.yml:18`)
  - **impact:** exfiltrate the listed secrets
- **CRITICAL** · `AP-4612776037` · indirect-injection in 'apply' -&gt; write-token, oidc (MEDIUM confidence)
  - *entry* — 'pull\_request\_target' event on chain/.github/workflows/triage.yml, which calls this file (`chain/.github/workflows/triage.yml:1`)
  - *foothold* — R2 indirect-injection: attacker text reaches a shell through an intermediate value (`chain/.github/workflows/reusable-label.yml:14`)
  - *capability* — GITHUB\_TOKEN can write: pull-requests (`chain/.github/workflows/reusable-label.yml:10`)
  - *capability* — Can mint OIDC tokens (cloud federation / trusted publishing) (`chain/.github/workflows/reusable-label.yml:10`)
  - **impact:** change the repository's pull-requests with the job token; obtain cloud credentials / publish packages via OIDC
- **CRITICAL** · `AP-10692049ae` · pwn-request in 'triage' -&gt; secrets, write-token, oidc (MEDIUM confidence)
  - *entry* — An outsider triggers the 'pull\_request\_target' event (attacker-controllable input) (`github/.github/workflows/vulnerable.yml:13`)
  - *foothold* — R1 pwn-request: attacker-controlled PR code is checked out and executed (`github/.github/workflows/vulnerable.yml:21`)
  - *foothold* — R2 expression-injection: attacker text is executed as shell (`github/.github/workflows/vulnerable.yml:25`)
  - *capability* — Reads secrets: FIXTURE\_FAKE\_WEBHOOK\_TOKEN (`github/.github/workflows/vulnerable.yml:26`)
  - *capability* — GITHUB\_TOKEN with write-all (`github/.github/workflows/vulnerable.yml:15`)
  - *capability* — Can mint OIDC tokens (cloud federation / trusted publishing) (`github/.github/workflows/vulnerable.yml:15`)
  - **impact:** exfiltrate the listed secrets; push code, tags or releases with the job token; obtain cloud credentials / publish packages via OIDC
- **CRITICAL** · `AP-ce8c30db16` · variable-injection in 'mr\_lint' -&gt; secrets (MEDIUM confidence)
  - *entry* — An outsider triggers a merge request (author controls branch, title, code) (`gitlab/.gitlab-ci.yml:1`)
  - *foothold* — R2 variable-injection: MR-author text is expanded unquoted into a script (`gitlab/.gitlab-ci.yml:18`)
  - *capability* — Reads secrets: FIXTURE\_FAKE\_API\_TOKEN (`gitlab/.gitlab-ci.yml:13`)
  - **impact:** exfiltrate the listed secrets
- **CRITICAL** · `AP-debfa892a2` · groovy-interpolation in 'Build' -&gt; secrets (MEDIUM confidence)
  - *entry* — An outsider triggers a multibranch change request (author controls branch, title, code) (`jenkins/Jenkinsfile:1`)
  - *foothold* — R2 groovy-interpolation: change-request text is interpolated into a shell command (`jenkins/Jenkinsfile:19`)
  - *capability* — Reads secrets: FIXTURE\_FAKE\_DEPLOY\_TOKEN (`jenkins/Jenkinsfile:17`)
  - **impact:** exfiltrate the listed secrets
- **HIGH** · `AP-35bf2454fd` · macro-injection in 'build.validate' -&gt; runner (MEDIUM confidence)
  - *entry* — An outsider triggers a PR validation build (author controls branch, commit message, code) (`azure/azure-pipelines.yml:1`)
  - *foothold* — R2 macro-injection: PR-author text is macro-expanded into a script (`azure/azure-pipelines.yml:20`)
  - *foothold* — R2 macro-injection: PR-author text is macro-expanded into a script (`azure/azure-pipelines.yml:22`)
  - *capability* — Runs on a self-hosted agent pool (pool:SelfHostedPool): persistence (`azure/azure-pipelines.yml:15`)
  - **impact:** persist on the self-hosted runner and attack later jobs

| Priority | Rule | Location | Job | Severity | Confidence | Untrusted | Finding |
|---|---|---|---|---|---|---|---|
| **P0** | R2 `indirect-injection` | `chain/.github/actions/notify/action.yml:9` | composite | CRITICAL ↑ | MEDIUM | ⚠️ yes | Attacker-controllable data reaches a run in job 'composite' indirectly (github.head\_ref → caller input 'branch' → inputs.branch → run). The intermediate value ${{ inputs.branch }} is expanded into the script text before it runs, so routing data through an output, env var or input does not neutralize it. |
| **P0** | R5 `secret-untrusted-context` | `chain/.github/workflows/deploy.yml:18` | deploy | HIGH ↑ | MEDIUM | ⚠️ yes | Job 'deploy' uses repository secrets while reachable from an untrusted trigger (workflow triggered by workflow\_run). Combined with attacker-influenced execution this is the secret-exfiltration setup. |
| **P0** | R2 `indirect-injection` | `chain/.github/workflows/reusable-label.yml:14` | apply | CRITICAL ↑ | MEDIUM | ⚠️ yes | Attacker-controllable data reaches a run in job 'apply' indirectly (github.event.pull\_request.title → caller input 'title' → inputs.title → run). The intermediate value ${{ inputs.title }} is expanded into the script text before it runs, so routing data through an output, env var or input does not neutralize it. |
| **P0** | R4 `oidc-untrusted` | `chain/.github/workflows/reusable-label.yml:10` | apply | HIGH | HIGH | ⚠️ yes | Job 'apply' can mint OIDC tokens (id-token: write) while reachable from an untrusted trigger (workflow triggered by pull\_request\_target). Code execution in this job becomes federated cloud access or package-registry trusted publishing — the pivot used in 2026 npm supply-chain compromises. |
| **P0** | R1 `pwn-request` | `github/.github/workflows/vulnerable.yml:21` | triage | CRITICAL ↑ | MEDIUM | ⚠️ yes | Job 'triage' runs on pull\_request\_target (secrets and a privileged token available) and checks out PR-head code — attacker-controlled code executes in a privileged context (pwn-request pattern). This actions/checkout version carries GitHub's 2026 fork-checkout protection, which refuses fork code here at run time — the job is currently blocked or broken rather than exploitable, but any manual git checkout would bypass it. |
| **P0** | R2 `expression-injection` | `github/.github/workflows/vulnerable.yml:25` | triage | CRITICAL ↑ | HIGH | ⚠️ yes | Untrusted context 'github.event.pull\_request.title' is interpolated directly into a run script in job 'triage'. Its value is expanded before the shell parses the line, so crafted input becomes part of the command. |
| **P0** | R3 `unpinned-third-party` | `github/.github/workflows/vulnerable.yml:29` | triage | CRITICAL ↑ | HIGH | ⚠️ yes | Third-party action 'example-org/super-linter' is pinned to a mutable reference (@v3). A compromised or retagged release changes what this pipeline executes. |
| **P0** | R4 `oidc-untrusted` | `github/.github/workflows/vulnerable.yml:15` | triage | HIGH | HIGH | ⚠️ yes | Job 'triage' can mint OIDC tokens (id-token: write) while reachable from an untrusted trigger (workflow triggered by pull\_request\_target). Code execution in this job becomes federated cloud access or package-registry trusted publishing — the pivot used in 2026 npm supply-chain compromises. |
| **P0** | R5 `secret-echoed` | `github/.github/workflows/vulnerable.yml:27` | triage | CRITICAL ↑ | HIGH | ⚠️ yes | Secret(s) FIXTURE\_FAKE\_WEBHOOK\_TOKEN are written to the job log by an echo/print in job 'triage'. Log masking is best-effort and fails on transformed values. |
| **P0** | R5 `secret-untrusted-context` | `github/.github/workflows/vulnerable.yml:27` | triage | HIGH ↑ | MEDIUM | ⚠️ yes | Job 'triage' uses repository secrets while reachable from an untrusted trigger (workflow triggered by pull\_request\_target). Combined with attacker-influenced execution this is the secret-exfiltration setup. |
| **P0** | R6 `curl-pipe-shell` | `github/.github/workflows/vulnerable.yml:31` | triage | HIGH ↑ | HIGH | ⚠️ yes | Step 'install tool (unverified remote install; inert example domain)' pipes a remote download directly into an interpreter — the pipeline executes whatever the remote host serves, unverified. |
| **P0** | R2 `variable-injection` | `gitlab/.gitlab-ci.yml:18` | mr\_lint | CRITICAL ↑ | MEDIUM | ⚠️ yes | MR-author-controlled variable $CI\_MERGE\_REQUEST\_TITLE is expanded unquoted in a script line of job 'mr\_lint' — word splitting and option injection are possible on crafted titles/branch names. |
| **P0** | R5 `secret-echoed` | `gitlab/.gitlab-ci.yml:19` | mr\_lint | CRITICAL ↑ | MEDIUM | ⚠️ yes | Credential-looking variable(s) FIXTURE\_FAKE\_API\_TOKEN are echoed to the job log in 'mr\_lint'. CI log masking is best-effort and often bypassed by transformation. |
| **P0** | R6 `curl-pipe-shell` | `gitlab/.gitlab-ci.yml:20` | mr\_lint | HIGH ↑ | HIGH | ⚠️ yes | Step 'script\[2\]' pipes a remote download directly into an interpreter — the pipeline executes whatever the remote host serves, unverified. |
| **P0** | R2 `groovy-interpolation` | `jenkins/Jenkinsfile:19` | Build | CRITICAL ↑ | MEDIUM | ⚠️ yes | 'env.CHANGE\_TITLE' is Groovy-interpolated into a double-quoted sh step in stage 'Build': the value is substituted into the command string before the shell runs it (command injection on attacker-controllable change-request values). |
| **P0** | R6 `curl-pipe-shell` | `jenkins/Jenkinsfile:20` | Build | HIGH ↑ | MEDIUM | ⚠️ yes | Step 'sh@20' pipes a remote download directly into an interpreter — the pipeline executes whatever the remote host serves, unverified. |
| **P0** | R5 `secret-echoed` | `jenkins/Jenkinsfile:25` | Deploy | CRITICAL ↑ | MEDIUM | ⚠️ yes | Credential-looking variable(s) FIXTURE\_FAKE\_DEPLOY\_TOKEN are echoed to the job log in 'Deploy'. CI log masking is best-effort and often bypassed by transformation. |
| **P1** | R1 `self-hosted-pr` | `azure/azure-pipelines.yml:15` | build.validate | MEDIUM | MEDIUM | no | Job 'build.validate' runs on a self-hosted runner/agent (pool:SelfHostedPool) in a pipeline reachable from PR validation builds. External code then runs on persistent infrastructure, where it can poison caches and tools used by later trusted jobs (persistence / lateral-movement risk). |
| **P1** | R2 `macro-injection` | `azure/azure-pipelines.yml:20` | build.validate | HIGH | MEDIUM | no | Predefined variable 'Build.SourceBranchName' is macro-expanded ($(Build.SourceBranchName)) into an inline script in job 'build.validate'. Azure substitutes macros into the script text before it runs, and a PR author controls this value (branch names may legally contain $, ;, \| and backticks). |
| **P1** | R2 `macro-injection` | `azure/azure-pipelines.yml:22` | build.validate | HIGH | HIGH | no | Predefined variable 'Build.SourceVersionMessage' is macro-expanded ($(Build.SourceVersionMessage)) into an inline script in job 'build.validate'. Azure substitutes macros into the script text before it runs, and a PR author controls this value (branch names may legally contain $, ;, \| and backticks). |
| **P1** | R6 `curl-pipe-shell` | `azure/azure-pipelines.yml:27` | build.validate | MEDIUM | HIGH | no | Step 'Bash@3' pipes a remote download directly into an interpreter — the pipeline executes whatever the remote host serves, unverified. |
| **P1** | R1 `dangerous-trigger` | `chain/.github/workflows/deploy.yml:4` | — | HIGH | MEDIUM | ⚠️ yes | Trigger 'workflow\_run' runs this workflow with secrets access on attacker-controllable events. No PR-head checkout was detected, but any future step that touches untrusted input inherits this privileged context. |
| **P1** | R1 `artifact-poisoning` | `chain/.github/workflows/deploy.yml:13` | deploy | MEDIUM | MEDIUM | ⚠️ yes | Job 'deploy' downloads artifacts inside a workflow\_run-triggered workflow. Artifacts produced by the triggering (possibly fork PR) run are attacker-controlled input; extracting or executing them in this privileged context is the artifact-poisoning pattern. |
| **P1** | R1 `dangerous-trigger` | `chain/.github/workflows/triage.yml:4` | — | HIGH | MEDIUM | ⚠️ yes | Trigger 'pull\_request\_target' runs this workflow with secrets access on attacker-controllable events. No PR-head checkout was detected, but any future step that touches untrusted input inherits this privileged context. Since December 2026, GitHub blocks pull\_request\_target in public repositories unless an Actions event policy explicitly allows it. |
| **P1** | R2 `expression-injection` | `github/.github/workflows/push-injection.yml:15` | build | HIGH | HIGH | no | Untrusted context 'github.event.head\_commit' is interpolated directly into a run script in job 'build'. Its value is expanded before the shell parses the line, so crafted input becomes part of the command. |
| **P1** | R4 `write-all` | `github/.github/workflows/vulnerable.yml:15` | — | HIGH ↑ | HIGH | ⚠️ yes | permissions: write-all on workflow grants the token every scope (contents, packages, actions, id-token…) — far more than any single job needs. |
| **P1** | R3 `unpinned-first-party` | `github/.github/workflows/vulnerable.yml:39` | matrix-build | HIGH ↑ | HIGH | ⚠️ yes | First-party action 'actions/setup-python' is pinned to a mutable reference (@v5). A compromised or retagged release changes what this pipeline executes. |
| **P1** | R4 `oidc-untrusted` | `github/.github/workflows/vulnerable.yml:15` | matrix-build | HIGH | HIGH | ⚠️ yes | Job 'matrix-build' can mint OIDC tokens (id-token: write) while reachable from an untrusted trigger (workflow triggered by pull\_request\_target). Code execution in this job becomes federated cloud access or package-registry trusted publishing — the pivot used in 2026 npm supply-chain compromises. |
| **P1** | R3 `unpinned-first-party` | `github/.github/workflows/vulnerable.yml:21` | triage | HIGH ↑ | HIGH | ⚠️ yes | First-party action 'actions/checkout' is pinned to a mutable reference (@v4). A compromised or retagged release changes what this pipeline executes. |
| **P1** | R1 `mr-untrusted-context` | `gitlab/.gitlab-ci.yml:13` | mr\_lint | MEDIUM | MEDIUM | ⚠️ yes | Job 'mr\_lint' runs on merge\_request\_event while the pipeline defines credential-looking variables (FIXTURE\_FAKE\_API\_TOKEN). MR-triggered jobs process attacker-controllable input; exposing credentials to that context is the exfiltration setup. |

*…and 9 more — see the full JSON/HTML report.*

<details><summary><b>Remediations</b></summary>

- **R2 `indirect-injection`** at `chain/.github/actions/notify/action.yml:9` — Pass the intermediate value to the step through env: and reference it as a quoted shell variable ("$VALUE"); never interpolate ${{ steps.\*.outputs.\* }} / ${{ env.\* }} carrying untrusted data into script text.
- **R5 `secret-untrusted-context`** at `chain/.github/workflows/deploy.yml:18` — Move secret-using work to a workflow that runs only on trusted events, or gate it behind environment protection rules with required review.
- **R2 `indirect-injection`** at `chain/.github/workflows/reusable-label.yml:14` — Pass the intermediate value to the step through env: and reference it as a quoted shell variable ("$VALUE"); never interpolate ${{ steps.\*.outputs.\* }} / ${{ env.\* }} carrying untrusted data into script text.
- **R4 `oidc-untrusted`** at `chain/.github/workflows/reusable-label.yml:10` — Grant id-token: write only to a dedicated job that runs on trusted events (push to a protected branch, release), behind a protected environment, and scope cloud trust policies to that workflow, ref and environment.
- **R1 `pwn-request`** at `github/.github/workflows/vulnerable.yml:21` — Split the workflow: build/test untrusted PR code under the unprivileged pull\_request event and pass results as data; keep privileged jobs from checking out or executing PR-head refs. For comment-triggered workflows, verify the commenter's repository permission (not author\_association), pin the exact head SHA, and run without secrets.
- **R2 `expression-injection`** at `github/.github/workflows/vulnerable.yml:25` — Route the value through env: and reference it as a quoted shell variable, e.g. env: TITLE: ${{ &lt;expr&gt; }} then run: echo "$TITLE". The shell then receives the value as data, never as command text.
- **R3 `unpinned-third-party`** at `github/.github/workflows/vulnerable.yml:29` — Pin to a full commit SHA (uses: owner/action@&lt;40-hex-sha&gt; with a version comment) and update via a dependency bot; tags and branches are mutable. On GitHub, a lockfile made by \`gh actions-lock\` pins actions as well.
- **R4 `oidc-untrusted`** at `github/.github/workflows/vulnerable.yml:15` — Grant id-token: write only to a dedicated job that runs on trusted events (push to a protected branch, release), behind a protected environment, and scope cloud trust policies to that workflow, ref and environment.
- **R5 `secret-echoed`** at `github/.github/workflows/vulnerable.yml:27` — Never print secret expressions; pass secrets via env: to the consuming process and rely on masked, non-printed usage.
- **R5 `secret-untrusted-context`** at `github/.github/workflows/vulnerable.yml:27` — Move secret-using work to a workflow that runs only on trusted events, or gate it behind environment protection rules with required review.
- **R6 `curl-pipe-shell`** at `github/.github/workflows/vulnerable.yml:31` — Download to a file, verify a pinned checksum (sha256sum -c) or signature, then execute; or install from a pinned package.
- **R2 `variable-injection`** at `gitlab/.gitlab-ci.yml:18` — Always double-quote the expansion ("$CI\_MERGE\_REQUEST\_TITLE") and pass it as data, never build command text from it.
- **R5 `secret-echoed`** at `gitlab/.gitlab-ci.yml:19` — Do not print credential variables; pass them directly to the consuming tool via the environment.
- **R6 `curl-pipe-shell`** at `gitlab/.gitlab-ci.yml:20` — Download to a file, verify a pinned checksum (sha256sum -c) or signature, then execute; or install from a pinned package.
- **R2 `groovy-interpolation`** at `jenkins/Jenkinsfile:19` — Use a single-quoted Groovy string and read the value as a shell environment variable (sh 'echo "$CHANGE\_TITLE"'), so the shell receives it as data.
- **R6 `curl-pipe-shell`** at `jenkins/Jenkinsfile:20` — Download to a file, verify a pinned checksum (sha256sum -c) or signature, then execute; or install from a pinned package.
- **R5 `secret-echoed`** at `jenkins/Jenkinsfile:25` — Do not print credential variables; pass them directly to the consuming tool via the environment.
- **R1 `self-hosted-pr`** at `azure/azure-pipelines.yml:15` — Use ephemeral, hosted runners for PR-triggered work, or isolate PR jobs on a dedicated ephemeral runner group, and require approval for outside contributors.
- **R2 `macro-injection`** at `azure/azure-pipelines.yml:20` — Read the value from the environment instead: Azure exposes it as an env var (e.g. "$BUILD\_SOURCEBRANCHNAME" in bash, $env:BUILD\_SOURCEBRANCHNAME in PowerShell), always quoted.
- **R2 `macro-injection`** at `azure/azure-pipelines.yml:22` — Read the value from the environment instead: Azure exposes it as an env var (e.g. "$BUILD\_SOURCEVERSIONMESSAGE" in bash, $env:BUILD\_SOURCEVERSIONMESSAGE in PowerShell), always quoted.
- **R6 `curl-pipe-shell`** at `azure/azure-pipelines.yml:27` — Download to a file, verify a pinned checksum (sha256sum -c) or signature, then execute; or install from a pinned package.
- **R1 `dangerous-trigger`** at `chain/.github/workflows/deploy.yml:4` — Prefer the unprivileged pull\_request event where possible; otherwise scope permissions to the minimum and never check out or execute PR-controlled content in this workflow.
- **R1 `artifact-poisoning`** at `chain/.github/workflows/deploy.yml:13` — Treat downloaded artifacts as untrusted data: never execute them, extract them outside the workspace, validate structure/paths before use, and keep this workflow's permissions minimal.
- **R1 `dangerous-trigger`** at `chain/.github/workflows/triage.yml:4` — Prefer the unprivileged pull\_request event where possible; otherwise scope permissions to the minimum and never check out or execute PR-controlled content in this workflow.
- **R2 `expression-injection`** at `github/.github/workflows/push-injection.yml:15` — Route the value through env: and reference it as a quoted shell variable, e.g. env: TITLE: ${{ &lt;expr&gt; }} then run: echo "$TITLE". The shell then receives the value as data, never as command text.
- **R4 `write-all`** at `github/.github/workflows/vulnerable.yml:15` — Add an explicit least-privilege block, e.g. permissions: { contents: read } at the workflow top level, widening only the scopes a specific job needs.
- **R3 `unpinned-first-party`** at `github/.github/workflows/vulnerable.yml:39` — Pin to a full commit SHA (uses: owner/action@&lt;40-hex-sha&gt; with a version comment) and update via a dependency bot; tags and branches are mutable. On GitHub, a lockfile made by \`gh actions-lock\` pins actions as well.
- **R4 `oidc-untrusted`** at `github/.github/workflows/vulnerable.yml:15` — Grant id-token: write only to a dedicated job that runs on trusted events (push to a protected branch, release), behind a protected environment, and scope cloud trust policies to that workflow, ref and environment.
- **R3 `unpinned-first-party`** at `github/.github/workflows/vulnerable.yml:21` — Pin to a full commit SHA (uses: owner/action@&lt;40-hex-sha&gt; with a version comment) and update via a dependency bot; tags and branches are mutable. On GitHub, a lockfile made by \`gh actions-lock\` pins actions as well.
- **R1 `mr-untrusted-context`** at `gitlab/.gitlab-ci.yml:13` — Mark sensitive variables as protected (branch-restricted) so MR pipelines cannot read them, or split MR validation into a job without credentials.
- **R3 `image-mutable-latest`** at `gitlab/.gitlab-ci.yml:14` — Pin the image to an immutable digest: image@sha256:&lt;digest&gt;.
- **R1 `pr-context-credentials`** at `jenkins/Jenkinsfile:17` — Move credential-using stages behind a trusted-branch condition (when { not { changeRequest() } }) or a separate job that does not build PR code.
- **R3 `image-mutable-latest`** at `jenkins/Jenkinsfile:11` — Pin the image to an immutable digest: image@sha256:&lt;digest&gt;.
- **R3 `unpinned-repository-resource`** at `azure/azure-pipelines.yml:6` — Pin the repository resource to a tag (ref: refs/tags/&lt;tag&gt;) and protect it, or vendor the template.
- **R5 `debug-logging`** at `azure/azure-pipelines.yml:10` — Remove system.debug from the pipeline file; enable debug logging ad hoc for a single manual run when needed.
- **R3 `image-mutable-latest`** at `azure/azure-pipelines.yml:18` — Pin the image to an immutable digest: image@sha256:&lt;digest&gt;.
- **R5 `plaintext-secret`** at `gitlab/.gitlab-ci.yml:1` — Store the value in the CI system's secret store and reference it; rotate the credential if it was real.
- **R1 `credential-persistence`** at `github/.github/workflows/vulnerable.yml:21` — Add 'persist-credentials: false' to the checkout step unless a later step genuinely needs the persisted token.
- **R3 `image-pinned-tag`** at `gitlab/.gitlab-ci.yml:23` — Pin the image to a digest: image@sha256:&lt;digest&gt;.

</details>

<details><summary>Warnings & notes</summary>

- `chain/.github/actions/notify/action.yml` — linked: called from chain/.github/workflows/triage.yml (job 'notify', pull\_request\_target)
- `chain/.github/workflows/reusable-label.yml` — linked: called from chain/.github/workflows/triage.yml (job 'label', pull\_request\_target)
- `clean/Jenkinsfile` — note: Jenkinsfile parsed structurally (best-effort); Groovy logic is not evaluated, so findings are capped at MEDIUM confidence
- `jenkins/Jenkinsfile` — note: Jenkinsfile parsed structurally (best-effort); Groovy logic is not evaluated, so findings are capped at MEDIUM confidence

</details>

<sub>↑ = severity escalated one level because the job is reachable from an untrusted trigger. Static analysis approximates reachability — see the project README for limitations.</sub>
