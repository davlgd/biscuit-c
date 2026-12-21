"""Publish a reviewed stable tag. Without --publish all GitHub access is read-only."""

import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
from pathlib import Path

REPO = "davlgd/biscuit-c"
API = f"repos/{REPO}"
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
BOOTSTRAP = "v0.13.0"
BOOTSTRAP_TIP = "a0da62105ea7bbc4ecffe438d9fa860000d68fb4"
BOOTSTRAP_TAG = "c0b57eaf64c44ff9b05d52788bd19b19c8d1bfe2"


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def git(*args):
    return subprocess.check_output(["git", *args])


def api(path, *, method="GET", data=None, pages=False):
    args = ["gh", "api", f"{API}/{path}", "--method", method]
    if pages:
        args += ["--paginate", "--slurp"]
    if data is not None:
        args += ["--input", "-"]
    result = subprocess.check_output(args, input=json.dumps(data).encode() if data else None)
    value = json.loads(result)
    return [row for page in value for row in page] if pages else value


def version(tag):
    match = VERSION.fullmatch(tag)
    require(match, "expected a stable vX.Y.Z tag")
    return tuple(map(int, match.groups()))


def checks(sha):
    runs = api(f"actions/runs?event=push&branch=main&head_sha={sha}&per_page=100")
    require(runs["total_count"] == len(runs["workflow_runs"]), "incomplete CI history")
    links = []
    for name in ("ci", "codeql"):
        matches = [r for r in runs["workflow_runs"]
                   if r["path"] == f".github/workflows/{name}.yml"
                   and r["head_sha"] == sha and r["head_branch"] == "main"
                   and r["event"] == "push"]
        require(matches, f"missing {name} run")
        run = max(matches, key=lambda r: r["id"])
        require(run["status"] == "completed" and run["conclusion"] == "success",
                f"{name} must pass on main")
        links.append(f"[{name}]({run['html_url']})")
    return " · ".join(links)


def eligible(tag, expected):
    target = version(tag)
    ref = f"refs/tags/{tag}"
    oid = git("rev-parse", ref).decode().strip()
    remote = api(f"git/ref/tags/{tag}")["object"]
    require(remote["type"] == "tag" and remote["sha"] == oid, "expected unchanged annotated tag")
    sha = git("rev-parse", ref + "^{commit}").decode().strip()
    require(not expected or sha == expected, "push commit changed")
    if tag == BOOTSTRAP:
        require((sha, oid) == (BOOTSTRAP_TIP, BOOTSTRAP_TAG), "unexpected bootstrap tag")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"], check=True)
    tags = api("tags?per_page=100", pages=True)
    stable = [version(t["name"]) for t in tags if VERSION.fullmatch(t["name"])]
    require(stable and max(stable) == target, "only the newest stable tag can be published")
    milestones = api("milestones?state=all&per_page=100", pages=True)
    matching = [m for m in milestones if m["title"] in (tag, tag[1:])]
    require(len(matching) == 1 and matching[0]["open_issues"] == 0
            and matching[0]["closed_issues"] > 0, "missing or unfinished milestone")
    return sha, checks(sha)


def package(tag, sha, links):
    header = git("show", f"{sha}:biscuit.h")
    expected = dict(zip(("MAJOR", "MINOR", "PATCH"), tag[1:].split(".")))
    expected["STRING"] = f'"{tag[1:]}"'
    for key, value in expected.items():
        matches = re.findall(rf"^#define BS_VERSION_{key} (.+)$", header.decode(), re.M)
        require(matches == [value], "header version mismatch")
    digest = hashlib.sha256(header).hexdigest()
    files = {"biscuit.h": header, "biscuit.h.sha256": f"{digest}  biscuit.h\n".encode()}
    path = f"docs/releases/{tag[1:]}.md"
    # The first release predates the notes convention.
    notes = Path(path).read_bytes() if tag == BOOTSTRAP else git("show", f"{sha}:{path}")
    require(notes.strip(), "empty release notes")
    body = notes.decode().strip() + f"\n\nCommit `{sha}` · {links}\n\nSHA-256 of `biscuit.h`\n\n`{digest}`"
    return {"tag_name": tag, "name": f"biscuit-c {tag[1:]}", "body": body}, files


def upload(release_id, name, content):
    # Fixed endpoint and filenames. Never forward credentials through a redirect.
    conn = http.client.HTTPSConnection("uploads.github.com", timeout=60)
    try:
        conn.request("POST", f"/{API}/releases/{release_id}/assets?name={name}", content, {
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Content-Type": "application/octet-stream",
            "User-Agent": "biscuit-c-release",
        })
        require(conn.getresponse().status == 201, f"upload failed for {name}")
    finally:
        conn.close()


def verify_release(release, metadata, files, draft):
    require(release["draft"] is draft and not release["prerelease"], "unexpected release state")
    for key, value in metadata.items():
        require(release[key].replace("\r\n", "\n") == value, f"unexpected {key}")
    require(len(release["assets"]) == len(files), "unexpected asset count")
    for name, content in files.items():
        assets = [a for a in release["assets"] if a["name"] == name]
        require(len(assets) == 1 and assets[0]["state"] == "uploaded"
                and assets[0]["size"] == len(content)
                and assets[0]["digest"] == "sha256:" + hashlib.sha256(content).hexdigest(),
                f"asset mismatch for {name}")


def run(tag, publish, expected):
    sha, links = eligible(tag, expected)
    metadata, files = package(tag, sha, links)
    print(metadata["body"], flush=True)
    releases = api("releases?per_page=100", pages=True)
    require(not any(r["tag_name"] == tag for r in releases), "tag already has a release or draft")
    if not publish:
        return
    # The annotated tag already exists. Supplying an older target_commitish
    # could require workflow write permissions for an unrelated CI change.
    draft = api("releases", method="POST", data={**metadata, "draft": True})
    rid = int(draft["id"])
    print(f"Created draft {rid}", flush=True)
    for name, content in files.items():
        upload(rid, name, content)
    require(eligible(tag, sha) == (sha, links), "release inputs changed")
    path = f"releases/{rid}"
    verify_release(api(path), metadata, files, True)
    released = api(path, method="PATCH", data={"draft": False, "make_latest": "true"})
    verify_release(released, metadata, files, False)
    print(released["html_url"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    expected = None
    if args.publish:
        require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GH_TOKEN"),
                "publish only from GitHub Actions")
        if os.environ["GITHUB_EVENT_NAME"] == "push":
            expected = os.environ["GITHUB_SHA"]
        else:
            require(os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
                    and os.environ["GITHUB_REF"] == "refs/heads/main", "dispatch from main")
    run(args.tag, args.publish, expected)
