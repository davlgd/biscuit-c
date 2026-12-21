"""Offline publication checks with real Git objects and an in-memory GitHub API."""

import contextlib
import hashlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release


class Publication(unittest.TestCase):
    tag = "v1.2.3"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.org")
        self.git("config", "commit.gpgsign", "false")
        self.header = (
            b"#define BS_VERSION_MAJOR 1\n#define BS_VERSION_MINOR 2\n"
            b'#define BS_VERSION_PATCH 3\n#define BS_VERSION_STRING "1.2.3"\n'
        )
        Path("biscuit.h").write_bytes(self.header)
        Path("docs/releases").mkdir(parents=True)
        Path("docs/releases/1.2.3.md").write_text("Notes")
        self.git("add", ".")
        self.git("commit", "-qm", "Test")
        self.sha = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        self.git("tag", "-a", self.tag, "-m", "Test")
        self.ref = {"type": "tag", "sha": self.git("rev-parse", self.tag)}
        Path("biscuit.h").write_bytes(b"working copy must be ignored")
        self.runs = [
            dict(id=i, path=f".github/workflows/{name}.yml", event="push",
                 head_sha=self.sha, head_branch="main", status="completed",
                 conclusion="success", html_url=f"https://example.org/{i}")
            for i, name in enumerate(("ci", "codeql"))
        ]
        self.tags = [self.tag, "demo/workshop", "v1.1.12"]
        self.milestone = dict(title="1.2.3", open_issues=0, closed_issues=1)
        self.releases = []
        self.writes = []
        self.files = {}
        for name in ("api", "upload"):
            mock = patch.object(release, name, getattr(self, name))
            mock.start()
            self.addCleanup(mock.stop)

    def git(self, *args):
        return release.git(*args).decode().strip()

    def api(self, path, *, method="GET", data=None, pages=False):
        if method != "GET":
            self.writes.append(method)
        if path == f"git/ref/tags/{self.tag}":
            return {"object": self.ref}
        if path.startswith("actions/runs?"):
            return dict(total_count=len(self.runs), workflow_runs=self.runs)
        if path.startswith("tags?") and pages:
            return [dict(name=t) for t in self.tags]
        if path.startswith("milestones?") and pages:
            return [self.milestone]
        if path.startswith("releases?") and pages:
            return self.releases
        if path == "releases" and method == "POST":
            self.assertTrue(data["draft"])
            self.assertNotIn("target_commitish", data)
            self.draft = dict(data, id=8, prerelease=False, assets=[], html_url="example")
            return self.draft
        self.assertEqual(path, "releases/8")
        if method == "PATCH":
            self.draft.update(data)
        return self.draft

    def upload(self, rid, name, content):
        self.assertEqual(rid, 8)
        self.files[name] = content
        self.draft["assets"].append(dict(name=name, state="uploaded", size=len(content),
                                         digest="sha256:" + hashlib.sha256(content).hexdigest()))

    def publish(self, enabled=True):
        with contextlib.redirect_stdout(io.StringIO()):
            release.run(self.tag, enabled, self.sha)

    def test_exact_bytes(self):
        self.publish(False)
        self.assertFalse(self.writes)
        self.publish()
        self.assertEqual(self.writes, ["POST", "PATCH"])
        self.assertEqual(self.files["biscuit.h"], self.header)
        digest = hashlib.sha256(self.header).hexdigest()
        self.assertEqual(self.files["biscuit.h.sha256"], f"{digest}  biscuit.h\n".encode())

    def test_only_stable_versions(self):
        for tag in ("demo/workshop", "v1.2.3-rc1", "v01.2.3", "v1.2", "v1.2.3\n"):
            with self.assertRaises(SystemExit):
                release.version(tag)

    def test_wrong_version_or_push(self):
        with self.assertRaises(SystemExit):
            release.package("v1.2.4", self.sha, "")
        with self.assertRaises(SystemExit):
            release.eligible(self.tag, "f" * 40)

    def test_missing_or_newer_failed_check(self):
        run = self.runs.pop()
        with self.assertRaises(SystemExit):
            self.publish()
        self.runs.extend([run, dict(run, id=9, conclusion="failure")])
        with self.assertRaises(SystemExit):
            self.publish()
        self.assertFalse(self.writes)

    def test_lightweight_tag(self):
        self.ref = {"type": "commit", "sha": self.sha}
        with self.assertRaises(SystemExit):
            self.publish()
        self.assertFalse(self.writes)

    def test_existing_release_or_draft(self):
        for draft in (True, False):
            self.releases = [dict(tag_name=self.tag, draft=draft)]
            with self.assertRaises(SystemExit):
                self.publish()
        self.assertFalse(self.writes)

    def test_unfinished_milestone_or_newer_tag(self):
        self.milestone["open_issues"] = 1
        with self.assertRaises(SystemExit):
            self.publish()
        self.milestone["open_issues"] = 0
        self.tags.append("v1.10.0")
        with self.assertRaises(SystemExit):
            self.publish()
        self.assertFalse(self.writes)

    def test_moved_tag_during_upload(self):
        def move(*args):
            self.ref["sha"] = "0" * 40
        with patch.object(release, "upload", move), self.assertRaises(SystemExit):
            self.publish()
        self.assertEqual(self.writes, ["POST"])

    def test_damaged_asset_stays_in_draft(self):
        def damage(rid, name, content):
            self.upload(rid, name, content[::-1])
        with patch.object(release, "upload", damage), self.assertRaises(SystemExit):
            self.publish()
        self.assertEqual(self.writes, ["POST"])

    def test_outside_main(self):
        self.git("commit", "--allow-empty", "-qm", "Different tip")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("tag", "-f", "-a", self.tag, "-m", "Other", "HEAD")
        self.sha = self.git("rev-parse", "HEAD")
        self.ref["sha"] = self.git("rev-parse", self.tag)
        self.git("update-ref", "refs/remotes/origin/main", "HEAD^")
        with self.assertRaises(subprocess.CalledProcessError):
            self.publish()
        self.assertFalse(self.writes)


if __name__ == "__main__":
    unittest.main()
