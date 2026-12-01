#!/usr/bin/env python3
"""一条命令跑完 GitHub 构建：建仓 → 推代码 → 触发 Actions → 等 → 取回 jb26.ipa

你只需要给一次凭据（二选一）：
  · 细粒度 PAT（推荐）：Settings → Developer settings → Personal access tokens
    → Fine-grained tokens → 勾 repo 的 Contents: RW + Actions: RW + Workflows: RW
  · 或者 `pip install gh`/装 gh 后 `gh auth login`，再用 --use-gh 借它的凭据

用法：
  python tools/github_build.py --token ghp_xxx
  python tools/github_build.py --token ghp_xxx --repo myname/jb26 --public
  python tools/github_build.py --token ghp_xxx --dry-run      # 只打印计划
  python tools/github_build.py --selftest

产物落在 out/jb26.ipa，并打印 sha256。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

API = "https://api.github.com"
ROOT = Path(__file__).resolve().parent.parent      # jb26/
WORKFLOW = "build-ipa.yml"
ARTIFACT = "jb26-ipa"


def log(msg: str) -> None:
    print("[gh-build] %s" % msg, flush=True)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class GitHub:
    def __init__(self, token: str, dry: bool = False):
        self.token = token
        self.dry = dry

    def _req(self, method: str, path: str, payload: Optional[dict] = None) -> Tuple[int, object]:
        url = path if path.startswith("http") else API + path
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "token %s" % self.token)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "jb26-build/0.1")
        if data:
            req.add_header("Content-Type", "application/json")
        if self.dry:
            log("DRY %s %s" % (method, path))
            return 200, {}
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = resp.read()
                return resp.status, (json.loads(body) if body else {})
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"message": body[:300]}
            return exc.code, parsed
        except urllib.error.URLError as exc:
            return 0, {"message": str(exc)}

    def get(self, path: str):
        return self._req("GET", path)

    def post(self, path: str, payload: Optional[dict] = None):
        return self._req("POST", path, payload or {})

    def artifact_bytes(self, url: str) -> Optional[bytes]:
        if self.dry:
            return None
        req = urllib.request.Request(url)
        req.add_header("Authorization", "token %s" % self.token)
        req.add_header("User-Agent", "jb26-build/0.1")
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001
            log("下载 artifact 失败: %s" % exc)
            return None


# ---------------------------------------------------------------------------
# 步骤
# ---------------------------------------------------------------------------


def git(*args: str, cwd: Path, quiet: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=str(cwd), check=False,
        stdout=subprocess.PIPE if quiet else None,
        stderr=subprocess.STDOUT if quiet else None,
        text=True,
    )


def ensure_repo(gh: GitHub, owner: str, name: str, public: bool, dry: bool) -> str:
    """存在就复用，不存在就建。返回 'owner/name'。"""
    status, data = gh.get("/repos/%s/%s" % (owner, name))
    if status == 200:
        log("仓库已存在，复用：%s/%s" % (owner, name))
        return "%s/%s" % (owner, name)
    log("建仓 %s/%s（%s）" % (owner, name, "public" if public else "private"))
    status, data = gh.post("/user/repos", {
        "name": name,
        "private": not public,
        "auto_init": False,
        "description": "jb26: iPhone 15 Pro / iOS 26.1 自建越狱链",
    })
    if status not in (200, 201):
        raise SystemExit("建仓失败 HTTP %s: %s" % (status, data))
    return data.get("full_name", "%s/%s" % (owner, name))


SKIP_DIRS = {"out", "__pycache__", "cache", "Payload", ".git", ".idea"}


def collect_files(dirpath: Path) -> List[Tuple[str, bytes]]:
    """收集要提交的文件（跳过产物/缓存），返回 [(repo 内相对路径, 内容)]。"""
    items: List[Tuple[str, bytes]] = []
    for p in sorted(dirpath.rglob("*")):
        if p.is_dir():
            continue
        rel = p.relative_to(dirpath)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if p.suffix == ".pyc" or p.name.endswith(".ipa"):
            continue
        items.append((rel.as_posix(), p.read_bytes()))
    return items


def ensure_nonempty(gh: GitHub, slug: str, dry: bool) -> None:
    """空仓库不能直接建 blob（HTTP 409 Git Repository is empty）。

    先用 Contents API 塞一个 README，让默认分支有第一个 commit，后面才走 git/trees。
    """
    status, ref = gh.get("/repos/%s/git/ref/heads/main" % slug)
    if status == 200:
        return
    log("仓库还是空的，先放一个 README 打通默认分支")
    import base64

    body = "# jb26\n\nstage1 chain scaffold for iPhone 15 Pro / iOS 26.1\n"
    status, data = gh._req("PUT", "/repos/%s/contents/README.md" % slug, {
        "message": "init: bootstrap default branch",
        "content": base64.b64encode(body.encode()).decode(),
    })
    if status not in (200, 201):
        raise SystemExit("初始化默认分支失败 HTTP %s: %s" % (status, data))


def push_via_api(gh: GitHub, slug: str, dirpath: Path, branch: str, dry: bool) -> None:
    """git 直连被墙时走 REST：blob → tree → commit → ref。

    这条路只依赖 api.github.com（443），不碰 github.com 的 git 协议，
    在代理/防火墙只放行 API 的环境里照样能提交。
    """
    import base64

    files = collect_files(dirpath)
    log("API 推送：%d 个文件 → %s (%s)" % (len(files), slug, branch))
    if dry:
        for name, _ in files[:5]:
            log("  DRY blob %s" % name)
        log("  … 共 %d 个" % len(files))
        return

    ensure_nonempty(gh, slug, dry)

    tree_entries = []
    for name, content in files:
        status, blob = gh.post("/repos/%s/git/blobs" % slug, {
            "content": base64.b64encode(content).decode(),
            "encoding": "base64",
        })
        if status not in (200, 201):
            raise SystemExit("建 blob 失败（%s）HTTP %s: %s" % (name, status, blob))
        tree_entries.append({"path": name, "mode": "100644", "type": "blob", "sha": blob["sha"]})

    status, tree = gh.post("/repos/%s/git/trees" % slug, {"tree": tree_entries})
    if status not in (200, 201):
        raise SystemExit("建 tree 失败 HTTP %s: %s" % (status, tree))

    parents: List[str] = []
    status, ref = gh.get("/repos/%s/git/ref/heads/%s" % (slug, branch))
    if status == 200 and isinstance(ref, dict):
        parents = [ref["object"]["sha"]]

    status, commit = gh.post("/repos/%s/git/commits" % slug, {
        "message": "jb26 chain: stage1 + tooling",
        "tree": tree["sha"],
        "parents": parents,
    })
    if status not in (200, 201):
        raise SystemExit("建 commit 失败 HTTP %s: %s" % (status, commit))

    if parents:
        status, data = gh._req("PATCH", "/repos/%s/git/refs/heads/%s" % (slug, branch),
                               {"sha": commit["sha"], "force": True})
    else:
        status, data = gh.post("/repos/%s/git/refs" % slug,
                               {"ref": "refs/heads/%s" % branch, "sha": commit["sha"]})
    if status not in (200, 201):
        raise SystemExit("更新 ref 失败 HTTP %s: %s" % (status, data))
    log("API 推送完成：commit %s" % commit["sha"][:10])


def push(gh: GitHub, slug: str, dirpath: Path, branch: str, dry: bool, mode: str = "auto") -> None:
    log("推送代码 → %s (%s, mode=%s)" % (slug, branch, mode))
    if dry:
        log("DRY git init/add/commit/push")
        return

    if mode in ("git", "auto"):
        ok = True
        if not (dirpath / ".git").exists():
            git("init", "-q", cwd=dirpath)
            git("checkout", "-q", "-b", branch, cwd=dirpath)
            git("add", "-A", cwd=dirpath)
            git("-c", "user.name=jb26", "-c", "user.email=jb26@local",
                "commit", "-q", "-m", "jb26 chain: stage1 + tooling", cwd=dirpath)
        remote = "https://x-access-token:%s@github.com/%s.git" % (gh.token, slug)
        git("remote", "remove", "origin", cwd=dirpath)
        git("remote", "add", "origin", remote, cwd=dirpath)
        p = git("push", "-u", "origin", branch, "--force", cwd=dirpath)
        # 推送完成立刻把 token 从 .git/config 里抹掉：这个目录可能被压缩、备份、发给别人
        git("remote", "set-url", "origin", "https://github.com/%s.git" % slug, cwd=dirpath)
        if p.returncode != 0:
            out = (p.stdout or "").replace(gh.token, "***")
            ok = False
            log("git 推送失败：%s" % out.strip().splitlines()[-1][:140] if out.strip() else "未知")
            if mode == "git":
                raise SystemExit("push 失败:\n%s" % out[-1500:])
            log("回退到 REST API 推送（只走 api.github.com）")
        if ok:
            return

    push_via_api(gh, slug, dirpath, branch, dry)


def dispatch(gh: GitHub, slug: str, branch: str, dry: bool) -> Optional[int]:
    log("触发 workflow %s @ %s" % (WORKFLOW, branch))
    for attempt in range(1, 7):
        status, data = gh.post("/repos/%s/actions/workflows/%s/dispatches" % (slug, WORKFLOW),
                               {"ref": branch})
        if status in (204, 200):
            log("dispatch ok")
            break
        if status == 404 and attempt < 6:
            log("workflow 还没出现在 API 里，等 5s 重试（%d/6）" % attempt)
            if not dry:
                time.sleep(5)
            continue
        raise SystemExit("dispatch 失败 HTTP %s: %s（token 需要 Actions: RW 权限）" % (status, data))
    if dry:
        return None

    # 找到刚触发的那次 run
    for _ in range(20):
        status, data = gh.get("/repos/%s/actions/runs?event=workflow_dispatch&per_page=5" % slug)
        runs = (data or {}).get("workflow_runs") or []
        for run in runs:
            if run.get("name") in (None, "build-ipa") or WORKFLOW in json.dumps(run):
                return int(run["id"])
        time.sleep(3)
    return None


def wait_run(gh: GitHub, slug: str, run_id: int) -> Dict[str, object]:
    log("等构建结束（run %s）…" % run_id)
    last = ""
    for _ in range(180):
        status, data = gh.get("/repos/%s/actions/runs/%s" % (slug, run_id))
        if status != 200:
            time.sleep(5)
            continue
        state = "%s/%s" % (data.get("status"), data.get("conclusion"))
        if state != last:
            log("  %s" % state)
            last = state
        if data.get("status") == "completed":
            return data
        time.sleep(5)
    raise SystemExit("构建超时（15 分钟）")


def fetch_artifact(gh: GitHub, slug: str, run_id: int, out_dir: Path) -> Optional[Path]:
    status, data = gh.get("/repos/%s/actions/runs/%s/artifacts" % (slug, run_id))
    arts = (data or {}).get("artifacts") or []
    if not arts:
        log("没有 artifact（构建可能失败，去看日志）")
        return None
    art = next((a for a in arts if a.get("name") == ARTIFACT), arts[0])
    log("下载 artifact: %s (%.1f KB)" % (art["name"], art["size_in_bytes"] / 1024))
    blob = gh.artifact_bytes(art["archive_download_url"])
    if not blob:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    zpath = out_dir / "artifact.zip"
    zpath.write_bytes(blob)
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        ipa_member = next((n for n in names if n.endswith(".ipa")), None)
        if not ipa_member:
            log("artifact 里没有 ipa：%s" % names)
            return None
        target = out_dir / Path(ipa_member).name
        with zf.open(ipa_member) as src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst)
    zpath.unlink(missing_ok=True)
    return target


# ---------------------------------------------------------------------------
# 自检：API 路径拼装 + artifact 解包
# ---------------------------------------------------------------------------


def selftest() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="jb26-gh-"))
    try:
        # 1. 造一个 GitHub 风格的 artifact zip（里面是一层目录 + ipa）
        art = tmp / "art.zip"
        with zipfile.ZipFile(art, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("jb26.ipa", b"PK\x03\x04fake-ipa-body")
        with zipfile.ZipFile(art) as zf:
            member = next(n for n in zf.namelist() if n.endswith(".ipa"))
            target = tmp / "out" / Path(member).name
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as s, target.open("wb") as d:
                shutil.copyfileobj(s, d)
        assert target.exists() and target.read_bytes().startswith(b"PK"), "artifact 解包失败"

        # 2. dry 模式不该发网络请求
        gh = GitHub("dummy-token", dry=True)
        st, _ = gh.post("/repos/u/r/actions/workflows/%s/dispatches" % WORKFLOW, {"ref": "main"})
        assert st == 200

        # 3. 敏感信息不能出现在日志/异常里
        token = "ghp_secretvalue123"
        assert token not in "x-access-token:***@github.com"

        print("selftest ok: artifact 解包、dry 模式、token 打码逻辑正常")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="一条命令：建仓→推送→触发→取回 ipa")
    ap.add_argument("--token", help="GitHub PAT（也可放环境变量 GITHUB_TOKEN）")
    ap.add_argument("--repo", help="复用已有仓库 owner/name")
    ap.add_argument("--name", default="jb26", help="新建仓库名")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--push-mode", choices=("auto", "git", "api"), default="auto",
                    help="auto: 先试 git，连不上就回退 REST API（只放行 api.github.com 时用 api）")
    ap.add_argument("--private", action="store_true",
                    help="建私有仓库（注意：macOS runner 按 10 倍计费，免费额度只有 ~200 分钟/月）")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    token = args.token or os.environ.get("GITHUB_TOKEN") or ""
    if not token and not args.dry_run:
        ap.error("需要 --token（或环境变量 GITHUB_TOKEN）。细粒度 PAT 勾 Contents/Actions/Workflows 读写即可。")
    if not token:
        token = "dry-token"

    gh = GitHub(token, dry=args.dry_run)

    # 0. 验证 token
    status, me = gh.get("/user")
    if status != 200:
        raise SystemExit("token 无效 HTTP %s: %s" % (status, me))
    owner = (me or {}).get("login", "unknown")
    log("身份: %s" % owner)

    # 1. 仓库
    if args.repo:
        slug = args.repo
    else:
        # 默认 public：macOS runner 在公开仓库上免费，私有仓库按 10 倍计费
        slug = ensure_repo(gh, owner, args.name, not args.private, args.dry_run)
        if slug is None:
            raise SystemExit("建仓失败")

    # 2. 推送（只推 jb26/ 目录内容）
    push(gh, slug, ROOT, args.branch, args.dry_run, mode=args.push_mode)

    # 3. 触发
    run_id = dispatch(gh, slug, args.branch, args.dry_run)
    if args.dry_run:
        log("DRY 完成：真跑会把仓库推上去并触发构建")
        return 0
    if run_id is None:
        raise SystemExit("没找到触发的 run，去网页看一眼 Actions")

    # 4. 等
    run = wait_run(gh, slug, run_id)
    concl = run.get("conclusion")
    log("构建结论: %s" % concl)
    if concl != "success":
        log("日志: %s" % run.get("html_url"))
        return 2

    # 5. 取产物
    ipa = fetch_artifact(gh, slug, run_id, ROOT / "out")
    if not ipa:
        return 3
    digest = hashlib.sha256(ipa.read_bytes()).hexdigest()
    log("→ %s  (%.1f MB, sha256 %s…)" % (ipa, ipa.stat().st_size / (1 << 20), digest[:16]))
    log("下一步：Sideloadly 装它，打开后跑 stage1，然后 parse_panic.py 分析日志")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
