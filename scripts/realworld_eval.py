"""Reproducible real-world evaluation: clone a pinned corpus and scan it.

    python scripts/realworld_eval.py --workdir /tmp/pw-corpus            # clone + scan
    python scripts/realworld_eval.py --workdir /tmp/pw-corpus --pin      # record HEAD SHAs

Each project is fetched with a sparse, blob-less clone (only pipeline
directories), checked out at the commit pinned in CORPUS, and scanned with
Pipeward's defaults. The script writes `results.json` and `results.md` to the
workdir with per-project and per-platform aggregates: files, parse failures,
findings by priority, attack paths and scan time.

Findings are reported only in aggregate. Pipeward's docs never name a specific
vulnerable workflow in a third-party project (see docs/benchmarks/evaluation.md,
"Responsible disclosure").
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pipeward.core.engine import scan  # noqa: E402
from pipeward.core.models import ScanConfig  # noqa: E402

# Pipeline locations fetched by the sparse checkout (gitignore-style patterns,
# so nested Jenkinsfiles, GitLab includes and Azure templates come too).
SPARSE_PATTERNS = [
    "/.gitignore",
    "/.github/",
    "/.gitlab/",
    "/.forgejo/",
    "/.gitea/",
    "**/.gitlab-ci.yml",
    "**/*.gitlab-ci.yml",
    "**/Jenkinsfile*",
    "**/azure-pipelines*.yml",
    "**/azure-pipelines*.yaml",
    "**/.azure-pipelines/",
    "**/azure-pipelines/",
    "**/.azuredevops/",
    "**/.pipelines/",
    "**/pipelines/",
    "/ci/",
]

# (name, clone URL, pinned commit SHA, primary platform). SHAs pin what was
# measured; `--pin` refreshes them to each default branch's HEAD.
CORPUS: list[tuple[str, str, str, str]] = [
    # GitHub Actions
    (
        "home-assistant/core",
        "https://github.com/home-assistant/core",
        "559ba0c31e1af9d89936bf9a4e6757d45f10db4b",
        "github",
    ),
    (
        "nodejs/node",
        "https://github.com/nodejs/node",
        "cd30a4c66fdb047c7bbb8bb025b4a83b9aa8935c",
        "github",
    ),
    (
        "python/cpython",
        "https://github.com/python/cpython",
        "0c20f5d436c16e0952937d79c5af9376a20108bc",
        "github",
    ),
    (
        "fastapi/fastapi",
        "https://github.com/fastapi/fastapi",
        "37949d8ed5ff3be17e3ef776e8dd41f991707001",
        "github",
    ),
    (
        "ultralytics/ultralytics",
        "https://github.com/ultralytics/ultralytics",
        "7f12771e555e4aba3baf9d44da5ddfe1b1631e7f",
        "github",
    ),
    (
        "actions/runner",
        "https://github.com/actions/runner",
        "f3b3efe95b57c1d1c992f32756c469107eada60d",
        "github",
    ),
    (
        "rust-lang/rust",
        "https://github.com/rust-lang/rust",
        "f25449cec7c301a1bebd93f6acd67df777e9483f",
        "github",
    ),
    (
        "TanStack/query",
        "https://github.com/TanStack/query",
        "d6d7b71140662bfc6e9f5c7ea75028a6e55f4f92",
        "github",
    ),
    (
        "pallets/flask",
        "https://github.com/pallets/flask",
        "49943b5a94413a530761350f04e896f76e8d620e",
        "github",
    ),
    (
        "pytorch/pytorch",
        "https://github.com/pytorch/pytorch",
        "b38edfa20db98e95f0d507fb341b23f5edb8ee13",
        "github",
    ),
    (
        "vercel/next.js",
        "https://github.com/vercel/next.js",
        "e8c64a8be8626657558e55973fc4208de1328824",
        "github",
    ),
    (
        "facebook/react",
        "https://github.com/facebook/react",
        "7e9ed6ee3966f569b551853e38b74d0a258ca7b1",
        "github",
    ),
    (
        "grafana/grafana",
        "https://github.com/grafana/grafana",
        "c7eee586f99d5f89e413570441f39a548093ed1c",
        "github",
    ),
    (
        "hashicorp/terraform",
        "https://github.com/hashicorp/terraform",
        "ff79b3b490ca06ec4acc0003212f46a0e89c9008",
        "github",
    ),
    # GitLab CI
    (
        "gitlab-org/gitlab-runner",
        "https://gitlab.com/gitlab-org/gitlab-runner",
        "a792f0a3c0469f9737d15d76c4717125c721a3fe",
        "gitlab",
    ),
    (
        "inkscape/inkscape",
        "https://gitlab.com/inkscape/inkscape",
        "5ee9fcf0cec5cceaaa3afb7cca162c3f10a2e964",
        "gitlab",
    ),
    (
        "fdroid/fdroidserver",
        "https://gitlab.com/fdroid/fdroidserver",
        "4fec67d28e7a2517f1ee594181ec5635bd809273",
        "gitlab",
    ),
    (
        "GNOME/gtk",
        "https://gitlab.gnome.org/GNOME/gtk",
        "09b18c3fcb40f9ded12f38c74918416381866a23",
        "gitlab",
    ),
    (
        "freedesktop/mesa",
        "https://gitlab.freedesktop.org/mesa/mesa",
        "1606664f3a4db03b989fb9ef3f6ef3098a520787",
        "gitlab",
    ),
    # Jenkins
    (
        "jenkinsci/jenkins",
        "https://github.com/jenkinsci/jenkins",
        "79e054080850067239ed61996ccc8822846aaef2",
        "jenkins",
    ),
    (
        "jenkinsci/pipeline-examples",
        "https://github.com/jenkinsci/pipeline-examples",
        "fb9575a8182b51614f5f0df912b46b37d95fbb8d",
        "jenkins",
    ),
    (
        "apache/kafka",
        "https://github.com/apache/kafka",
        "ad4bd85dba50c16f2b2829701161231c5e26df9f",
        "jenkins",
    ),
    (
        "apache/maven",
        "https://github.com/apache/maven",
        "d6585946aab6f8ffd10003945d19da19b0a463ed",
        "jenkins",
    ),
    # Azure Pipelines
    (
        "microsoft/azure-pipelines-yaml",
        "https://github.com/microsoft/azure-pipelines-yaml",
        "d5eca15fd05fcdc88ca4db88c5c7cbda0fd687a7",
        "azure",
    ),
    (
        "microsoft/vscode",
        "https://github.com/microsoft/vscode",
        "8edcafec50cba9ee08c1307957fbbe2e57460909",
        "azure",
    ),
    (
        "dotnet/runtime",
        "https://github.com/dotnet/runtime",
        "56d718e5eb4aaacfe2652765615a8e4e3a17ecf8",
        "azure",
    ),
    (
        "microsoft/terminal",
        "https://github.com/microsoft/terminal",
        "669b3e3ce1aaf0bfe5ae2a96f4fd1ea693e6b21d",
        "azure",
    ),
    # Forgejo / Gitea Actions
    (
        "forgejo/forgejo",
        "https://codeberg.org/forgejo/forgejo",
        "764c11b45e8ea13965507a581094dbd9193449f4",
        "forgejo",
    ),
    (
        "forgejo/runner",
        "https://code.forgejo.org/forgejo/runner",
        "e5c5a19665648550c01eec099e030e2dba4c3a69",
        "forgejo",
    ),
    (
        "gitea/act_runner",
        "https://gitea.com/gitea/act_runner",
        "6c0aff784bf81d5426b3ead68c1e631167df2eba",
        "gitea",
    ),
]


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True, timeout=600
    ).stdout.strip()


def fetch(workdir: Path, name: str, url: str, sha: str) -> Path:
    dest = workdir / name.replace("/", "__")
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        _git("init", "-q", cwd=dest)
        _git("remote", "add", "origin", url, cwd=dest)
        _git("config", "core.sparseCheckout", "true", cwd=dest)
    _git("sparse-checkout", "set", "--no-cone", *SPARSE_PATTERNS, cwd=dest)
    ref = sha or "HEAD"
    _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", ref, cwd=dest)
    _git("checkout", "-q", "--force", "FETCH_HEAD", cwd=dest)
    return dest


def evaluate(workdir: Path, corpus: list[tuple[str, str, str, str]]) -> dict:
    projects = []
    per_platform: dict[str, Counter] = defaultdict(Counter)
    for name, url, sha, primary in corpus:
        try:
            repo = fetch(workdir, name, url, sha)
        except subprocess.CalledProcessError as exc:
            print(f"  ! {name}: fetch failed: {exc.stderr.strip()[:200]}", file=sys.stderr)
            continue
        commit = _git("rev-parse", "HEAD", cwd=repo)
        start = time.perf_counter()
        report = scan(repo, ScanConfig())
        elapsed = time.perf_counter() - start
        parse_failures = [
            s for s in report.skipped if not s["reason"].startswith(("note:", "linked:"))
        ]
        platforms = Counter()
        for path in report.files_scanned:
            platforms[_platform_of(repo, path)] += 1
        counts = report.priority_counts
        row = {
            "project": name,
            "url": url,
            "commit": commit,
            "primary_platform": primary,
            "files": len(report.files_scanned),
            "files_by_platform": dict(platforms),
            "parse_failures": len(parse_failures),
            "findings": len(report.findings),
            "P0": counts["P0"],
            "P1": counts["P1"],
            "P2": counts["P2"],
            "P3": counts["P3"],
            "attack_paths": len(report.attack_paths),
            "score": report.score,
            "grade": report.grade,
            "seconds": round(elapsed, 3),
            "kinds": dict(Counter(f.kind for f in report.findings).most_common()),
        }
        projects.append(row)
        for plat, n in platforms.items():
            per_platform[plat]["files"] += n
        for f in report.findings:
            per_platform[_platform_of(repo, f.file_path)]["findings"] += 1
        print(
            f"  {name:34} {row['files']:4} files  {row['findings']:4} findings  "
            f"{row['attack_paths']:2} paths  {row['grade']}  {elapsed:.2f}s"
        )
    return {"projects": projects, "per_platform": {k: dict(v) for k, v in per_platform.items()}}


def _platform_of(repo: Path, rel_path: str) -> str:
    """The platform the engine assigns (same order, same content sniffing)."""
    from pipeward.core.engine import _sniff
    from pipeward.platforms import ALL_PLATFORMS

    for key, platform in ALL_PLATFORMS.items():
        if platform.matches(rel_path) or (
            platform.candidate(rel_path) and _sniff(repo / rel_path, platform)
        ):
            return key
    return "gitlab"  # only GitLab follows includes outside its own file names


def render_markdown(results: dict) -> str:
    """Per-project table for docs/benchmarks/evaluation.md.

    Attack paths are reported only as a corpus total: the docs never point at a
    specific exploitable workflow in a third-party project.
    """
    rows = results["projects"]
    total = Counter()
    for r in rows:
        for k in ("files", "parse_failures", "findings", "P0", "P1", "P2", "P3", "attack_paths"):
            total[k] += r[k]
        total["seconds"] += r["seconds"]
    lines = [
        f"**{len(rows)} projects · {total['files']} pipeline files · "
        f"{total['seconds']:.1f} s total scan time · {total['parse_failures']} files not "
        f"parseable · {total['attack_paths']} attack paths**",
        "",
        "| Project | CI system | Files | P0 | P1 | P2 | P3 | Grade | Scan time |",
        "|---|---|--:|--:|--:|--:|--:|:-:|--:|",
    ]
    for r in rows:
        lines.append(
            f"| [{r['project']}]({r['url']}) | {r['primary_platform']} | {r['files']} | "
            f"{r['P0']} | {r['P1']} | {r['P2']} | {r['P3']} | {r['grade']} | "
            f"{r['seconds']:.2f} s |"
        )
    lines += [
        f"| **Total** | | **{total['files']}** | **{total['P0']}** | **{total['P1']}** | "
        f"**{total['P2']}** | **{total['P3']}** | | **{total['seconds']:.1f} s** |",
        "",
        "| CI system | Files scanned | Findings |",
        "|---|--:|--:|",
    ]
    for plat, agg in sorted(results["per_platform"].items()):
        lines.append(f"| {plat} | {agg.get('files', 0)} | {agg.get('findings', 0)} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--workdir", required=True, type=Path)
    ap.add_argument("--only", nargs="*", help="evaluate only these project names")
    ap.add_argument("--pin", action="store_true", help="print CORPUS with current HEAD SHAs")
    args = ap.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=True)
    corpus = [c for c in CORPUS if not args.only or c[0] in args.only]
    results = evaluate(args.workdir, corpus)
    (args.workdir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (args.workdir / "results.md").write_text(render_markdown(results), encoding="utf-8")
    if args.pin:
        for r in results["projects"]:
            print(
                f'    ("{r["project"]}", "{r["url"]}", "{r["commit"]}", "{r["primary_platform"]}"),'
            )
    print(f"wrote {args.workdir / 'results.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
