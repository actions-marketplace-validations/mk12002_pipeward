---
title: Pipeward - CI/CD attack paths
emoji: 🛡️
colorFrom: indigo
colorTo: gray
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: Can a pull request take over your CI/CD pipeline?
tags:
  - security
  - ci-cd
  - github-actions
  - devsecops
  - static-analysis
---

# Pipeward

Paste a GitHub Actions, GitLab CI, Jenkins or Azure Pipelines definition. Pipeward shows what an outsider could
reach, through which step, and how to fix it.

This Space runs the released [`pipeward`](https://pypi.org/project/pipeward/) package inside your browser.
The page downloads Python and the package, but **your pipeline is never uploaded**.

For whole repositories, autofix, baselines and pull-request checks, use the full tool:

```bash
pip install pipeward
pipeward scan .
```

[Source](https://github.com/mk12002/pipeward) · [Docs](https://mk12002.github.io/pipeward/) · Apache-2.0
