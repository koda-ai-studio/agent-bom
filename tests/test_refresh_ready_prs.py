"""Exercise branch refresh against an isolated local origin without GitHub credentials."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

AUTOMATION = Path("scripts/refresh_ready_prs.sh").resolve()
LOCAL = Path("scripts/refresh-pr-branch.sh").resolve()


def test_refresh_requires_signatures_and_automation_signoff():
    assert "commit-tree -S" in AUTOMATION.read_text()
    assert "Signed-off-by:" in AUTOMATION.read_text()
    assert "switch -q --detach" not in AUTOMATION.read_text()
    assert "x-access-token:" not in AUTOMATION.read_text()
    assert "rebase --gpg-sign" in LOCAL.read_text()
    assert "Update branch" in Path(".github/PULL_REQUEST_TEMPLATE.md").read_text()


def _mock_refresh_api(tmp_path: Path, scenario: str, before: str, original: str, base: str) -> bool:
    web = scenario.startswith("web")
    gh = tmp_path / "gh"
    data = """#!/usr/bin/env bash
case "$*" in
  "pr view "*) printf '{"isDraft":false,"baseRefName":"main","headRepositoryOwner":{"login":"example"},
"state":"OPEN","isCrossRepository":false,"autoMergeRequest":{},"headRefName":"topic","headRefOid":"%s",
"updatedAt":"2025-01-01T00:00:00Z","reviewDecision":"APPROVED"}' "$(git rev-parse topic)" ;;
  "api graphql -F sha="*) cat <<'JSON'
{"oid":"HEAD_SHA","signature":{"isValid":true,"wasSignedByGitHub":true},"message":"Merge branch 'main' into topic",
"parents":{"nodes":[{"oid":"FIRST_SHA","author":{"user":{"id":"owner-id"}},"signature":{"isValid":true}},{"oid":"SECOND_SHA"}]}}
JSON
    ;;
  "api graphql"*) printf '{"headRefName":"topic","baseRefName":"main","isCrossRepository":false,
"isInMergeQueue":false,"state":"OPEN","isDraft":false,"reviewDecision":"APPROVED",
"autoMergeRequest":{},"headRefOid":"%s","baseRefOid":"%s"}' "$(git rev-parse topic)" "$(git rev-parse main)" ;;
  *compare*) echo 1 ;;
  *pulls*) touch polled; git rev-parse topic ;;
  *) git rev-parse main ;;
esac
"""
    data = data.replace("HEAD_SHA", before).replace("FIRST_SHA", original).replace("SECOND_SHA", base)
    if not web:
        data = data.replace("Merge branch 'main' into topic", "Topic")
        if scenario == "changed-head":
            data = data.replace(before, base)
    else:
        if scenario != "web-stale":
            data = data.replace("echo 1", "echo 0")
        if scenario == "web-race":
            data = data.replace(')" ;;\n  *compare', ')" ; git update-ref refs/heads/topic HEAD ;;\n  *compare')
    if "owner" in scenario:
        data = data.replace("APPROVED", "REVIEW_REQUIRED").replace('"autoMergeRequest":{}', '"autoMergeRequest":null')
        data = data.replace('"headRefName":"topic"', '"author":{"id":"owner-id"},"headRefName":"topic"')
    replacements = {
        "web-owner-changed": (
            '"author":{"id":"owner-id"},"headRefName":"topic","baseRefName"',
            '"author":null,"headRefName":"topic","baseRefName"',
        ),
        "web-owner-queued": ('isInMergeQueue":false', 'isInMergeQueue":true'),
        "web-owner-unverified": ('"signature":{"isValid":true}}', '"signature":{"isValid":false}}'),
        "web-owner-other-parent": ('"user":{"id":"owner-id"}', '"user":{"id":"someone-else"}'),
        "web-owner-other-pr": ('"author":{"id":"owner-id"}', '"author":{"id":"someone-else"}'),
        "web-owner-spoof": ('"wasSignedByGitHub":true', '"wasSignedByGitHub":false'),
        "web-owner-fork": ('isCrossRepository":false', 'isCrossRepository":true'),
        "web-owner-changes-requested": ("REVIEW_REQUIRED", "CHANGES_REQUESTED"),
        "ordinary-owner": ('"autoMergeRequest":null', '"autoMergeRequest":{}'),
        "web-spoof": ('"wasSignedByGitHub":true', '"wasSignedByGitHub":false'),
        "web-unverified": ('"isValid":true', '"isValid":false'),
        "web-base": (f'"oid":"{base}"', f'"oid":"{original}"'),
        "web-message": ("into topic", "into topic with edits"),
        "web-retarget": ('"baseRefName":"main","isCrossRepository"', '"baseRefName":"next","isCrossRepository"'),
        "web-queued": ('isInMergeQueue":false', 'isInMergeQueue":true'),
        "ordinary-no-auto": ('"autoMergeRequest":{}', '"autoMergeRequest":null'),
        "web-no-auto": ('"autoMergeRequest":{}', '"autoMergeRequest":null'),
        "queued": ('isInMergeQueue":false', 'isInMergeQueue":true'),
        "approval-lost": ('false,"reviewDecision":"APPROVED"', 'false,"reviewDecision":"REVIEW_REQUIRED"'),
        "queue-unknown": ('isInMergeQueue":false', 'isInMergeQueue":null'),
        "unapproved": ("APPROVED", "REVIEW_REQUIRED"),
        "cross-repo": ('isCrossRepository":false', 'isCrossRepository":true'),
        "closed": ("OPEN", "CLOSED"),
        "base": ('"headRefName":"topic"', '"headRefName":"main"'),
        "changed-head": ('"$(git rev-parse topic)"', '"$(git rev-parse main)"'),
        "no-op": ("echo 1", "echo 0"),
        "invalid-comparison": ("echo 1", "echo bad"),
    }
    if scenario in replacements:
        data = data.replace(*replacements[scenario])
    gh.write_text(data)
    gh.chmod(0o700)
    return scenario in replacements


@pytest.mark.skipif(not all(shutil.which(x) for x in ("ssh-agent", "ssh-add", "jq", "bash")), reason="requires Git SSH signing and jq")
@pytest.mark.parametrize(
    "scenario",
    [
        "merge",
        "web",
        "web-owner",
        "web-owner-disabled",
        "web-owner-changed",
        "web-owner-queued",
        "web-owner-unverified",
        "web-owner-other-parent",
        "web-owner-other-pr",
        "web-owner-spoof",
        "web-owner-fork",
        "web-owner-changes-requested",
        "ordinary-owner",
        "web-spoof",
        "web-unverified",
        "web-extra",
        "web-base",
        "web-message",
        "web-retarget",
        "web-queued",
        "web-race",
        "web-dry",
        "web-stale",
        "web-no-auto",
        "ordinary-no-auto",
        "no-key",
        "conflict",
        "verification-failed",
        "unapproved",
        "cross-repo",
        "closed",
        "base",
        "changed-head",
        "no-op",
        "invalid-comparison",
        "queued",
        "approval-lost",
        "queue-unknown",
    ],
)
def test_automatic_refresh_only_publishes_verified_merges(tmp_path: Path, scenario: str):
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    key = ed25519.Ed25519PrivateKey.generate()
    env = {
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "GH_REPO": "example/repo",
        "GIT_PUSH_URL": str(tmp_path),
        "PR_NUMBER": "7",
        "AUTOMATION_COMMIT_NAME": "Test Bot",
        "AUTOMATION_COMMIT_EMAIL": "bot@example.org",
    }

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, env=env, text=True, timeout=10).strip()

    git("init", "-q", "-b", "main")
    git("config", "user.name", "Example")
    git("config", "user.email", "user@example.org")
    git("commit", "-qm", "Base", "--allow-empty")
    git("switch", "-qc", "topic")
    (tmp_path / "topic").write_text("topic")
    git("add", "topic")
    git("commit", "-qm", "Topic")
    original = git("rev-parse", "HEAD")
    git("switch", "-q", "main")
    (tmp_path / ("topic" if scenario == "conflict" else "base")).write_text("base")
    git("add", ".")
    git("commit", "-qm", "Update")
    web = scenario.startswith("web")
    base = git("rev-parse", "main")
    if web:
        env["REFRESH_ONLY"] = "true"
        git("switch", "-q", "topic")
        git("merge", "--no-ff", "--no-commit", "main")
        if scenario == "web-extra":
            (tmp_path / "extra").write_text("manual resolution")
            git("add", "extra")
        git("commit", "-qm", "Merge branch 'main' into topic")
        git("switch", "-q", "main")
        if scenario == "web-stale":
            git("commit", "--allow-empty", "-qm", "Later main")
        if scenario == "web-dry":
            env["DRY_RUN"] = "true"
    before = git("rev-parse", "topic")
    changed = _mock_refresh_api(tmp_path, scenario, before, original, base)
    if "owner" in scenario and scenario != "web-owner-disabled":
        env["REFRESH_REPAIR_AUTHOR_ID"] = "owner-id"
    if changed:
        env["REFRESH_ONLY"] = "true"
    if scenario == "verification-failed":
        # A failed verification must stop the push even inside a conditional shell function.
        wrapper = tmp_path / "git"
        env["REAL_GIT"] = str(shutil.which("git"))
        wrapper.write_text('#!/usr/bin/env bash\nif [[ "$*" == *verify-commit* ]]; then exit 1; fi\nexec "$REAL_GIT" "$@"\n')
        wrapper.chmod(0o700)
    if scenario != "no-key":
        env["AUTOMATION_SSH_SIGNING_KEY"] = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        ).decode()
    result = subprocess.run(["bash", str(AUTOMATION)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=25)
    if web and scenario not in {"web", "web-stale", "web-no-auto", "web-owner"}:
        assert git("rev-parse", "topic") == (base if scenario == "web-race" else before)
        assert "Published" not in result.stdout
        if scenario in {"web-extra", "web-race", "web-base"}:
            assert result.returncode != 0
        return
    if changed and not web:
        assert result.returncode == (1 if scenario in {"queue-unknown", "invalid-comparison"} else 0), result.stderr
        assert git("rev-parse", "topic") == original
        assert not (tmp_path / "polled").exists()
        assert "Published" not in result.stdout
        return
    if not web and scenario != "merge":
        assert result.returncode != 0
        assert git("rev-parse", "topic") == original
        return
    assert result.returncode == 0, result.stderr
    allowed = tmp_path / "allowed"
    allowed.write_text(
        "bot@example.org "
        + key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        + "\n"
    )
    git("config", "gpg.ssh.allowedSignersFile", str(allowed))
    assert "Published " + git("rev-parse", "topic") in result.stdout
    assert git("rev-parse", "topic^1") == original
    assert git("rev-parse", "topic^2") == base
    if web:
        assert git("rev-parse", "topic^{tree}") == git("rev-parse", before + "^{tree}")
        assert before in result.stdout
    assert git("log", "-1", "--format=%G?", "topic") == "G"
    assert git("log", "-1", "--format=%(trailers:key=Signed-off-by,valueonly)", "topic") == "Test Bot <bot@example.org>"


@pytest.mark.skipif(not all(shutil.which(x) for x in ("ssh-agent", "ssh-add", "bash")), reason="requires Git SSH signing")
@pytest.mark.parametrize("with_dco", [True, False])
@pytest.mark.parametrize("update", ["none", "clean", "extra", "remote", "remote-extra", "remote-commit"])
def test_local_rebase_checks_each_commit_before_publication(tmp_path: Path, with_dco: bool, update: str):
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    key = ed25519.Ed25519PrivateKey.generate()
    origin = tmp_path / "origin"
    clone = tmp_path / "clone"
    env = {"HOME": str(tmp_path), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

    def git(*args: str, repo=origin) -> str:
        return subprocess.check_output(["git", *args], cwd=repo, env=env, text=True, timeout=10).strip()

    origin.mkdir()
    git("init", "-q", "-b", "main")
    git("config", "user.name", "Example")
    git("config", "user.email", "user@example.org")
    git("commit", "-qm", "Base", "--allow-empty")
    git("switch", "-qc", "topic")
    (origin / "topic").write_text("topic")
    git("add", "topic")
    git("commit", *(["--signoff"] if with_dco else []), "-qm", "Earlier change")
    git("commit", "--signoff", "-qm", "Head", "--allow-empty")
    original = git("rev-parse", "HEAD")
    git("switch", "-q", "main")
    git("commit", "--allow-empty", "-qm", "Main update")
    if update != "none":
        git("switch", "-q", "topic")
        git("merge", "--no-ff", "--no-commit", "main")
        if update in {"extra", "remote-extra"}:
            (origin / "extra").write_text("must survive")
            git("add", "extra")
        git("commit", "-qm", "Update branch")
        original = git("rev-parse", "HEAD")
        git("switch", "-q", "main")
    git("clone", "-q", str(origin), str(clone))
    git("switch", "-q", "topic", repo=clone)
    git("config", "user.name", "Example", repo=clone)
    git("config", "user.email", "user@example.org", repo=clone)
    if update.startswith("remote"):
        git("reset", "--hard", "HEAD^1", repo=clone)
        if update == "remote-commit":
            git("switch", "-q", "topic")
            git("commit", "--allow-empty", "-qm", "Another contributor")
            original = git("rev-parse", "HEAD")
            git("switch", "-q", "main")
    local = git("rev-parse", "HEAD", repo=clone)
    public = tmp_path / "signing.pub"
    public.write_text(key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + "\n")
    allowed = tmp_path / "allowed"
    allowed.write_text("user@example.org " + public.read_text())
    git("config", "gpg.format", "ssh", repo=clone)
    git("config", "user.signingkey", str(public), repo=clone)
    git("config", "gpg.ssh.allowedSignersFile", str(allowed), repo=clone)
    # Let ssh-agent own the subprocess lifetime. The private key is only passed on stdin.
    with tempfile.TemporaryDirectory() as sockets:
        result = subprocess.run(
            ["ssh-agent", "-a", str(Path(sockets) / "agent"), "bash", "-c", 'ssh-add - && bash "$1" topic', "refresh", str(LOCAL)],
            input=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()),
            capture_output=True,
            cwd=clone,
            env=env,
            timeout=25,
        )
    if update in {"remote-extra", "remote-commit"}:
        assert result.returncode != 0
        assert git("rev-parse", "topic") == original
        assert git("rev-parse", "HEAD", repo=clone) == local
        return
    if update == "extra":
        assert result.returncode != 0 and b"merge changes" in result.stderr
        assert git("rev-parse", "topic") == original
        assert git("rev-parse", "HEAD", repo=clone) == original
        return
    if not with_dco:
        assert result.returncode != 0 and b"Missing matching DCO" in result.stderr
        assert git("rev-parse", "topic") == original
        return
    assert result.returncode == 0, result.stderr
    assert git("rev-parse", "topic~2") == git("rev-parse", "main")
    assert git("log", "--format=%G?", "origin/main..HEAD", repo=clone).splitlines() == ["G", "G"]


def test_keyless_refresh_limits_issuer_and_token_to_main_and_the_current_repo():
    import yaml

    workflow = yaml.load(Path(".github/workflows/auto-retrigger-stranded.yml").read_text(), Loader=yaml.BaseLoader)
    job = workflow["jobs"]["refresh"]
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert "vars.REFRESH_APP_CLIENT_ID" in job["if"]
    assert job["permissions"] == {"contents": "read", "pull-requests": "read", "id-token": "write"}
    mint = next(s for s in job["steps"] if "create-github-app-token@" in s.get("uses", ""))
    assert len(mint["uses"].split("@")[1]) == 40
    assert mint["with"] == {"client-id": "${{ vars.REFRESH_APP_CLIENT_ID }}", "permission-contents": "write"}
    refresh = job["steps"][-1]
    assert refresh["env"]["REFRESH_ONLY"] == "true"
    assert refresh["env"]["REFRESH_TOKEN"] == "${{ steps.installation.outputs.token }}"
    assert refresh["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "AUTOMATION_GITHUB_TOKEN" not in str(job)
    assert "id-token" not in workflow["jobs"]["scan"]["permissions"]


@pytest.mark.parametrize("variable,value", [("PR_NUMBER", "topic"), ("MIN_AGE_MINUTES", "1+1")])
def test_refresh_rejects_non_numeric_inputs_before_github(tmp_path: Path, variable: str, value: str):
    gh = tmp_path / "gh"
    gh.write_text("#!/bin/sh\ntouch called\nexit 1\n")
    gh.chmod(0o700)
    env = {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "GH_REPO": "example/repo", "PR_NUMBER": "7", variable: value}
    result = subprocess.run(["bash", str(AUTOMATION)], cwd=tmp_path, env=env, capture_output=True, timeout=5)
    assert result.returncode != 0
    assert not (tmp_path / "called").exists()
