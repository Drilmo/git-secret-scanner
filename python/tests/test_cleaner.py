"""Tests of Cleaner.clean around the history rewrite: the tool checks
(has_filter_repo, has_bfg), the refusals made before anything is touched, a
failing tool or step, a staged deletion kept, the final check of the current
files, the time limit of the tools and of git gc, and the BFG call.

git runs with GIT_CONFIG_GLOBAL=/dev/null (init_repo, a
mock.patch.dict(os.environ) undone by addCleanup). These tests need no
git-filter-repo: a refusal comes before any tool, and a failing tool is
simulated (the end-to-end cleans are in test_flux.py), except the few that
run it on a detached HEAD or with an old already_ran marker, which are
skipped where it is not installed.
"""

import dataclasses
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from gitsecret import cleaner, tui
from gitsecret.cleaner import Cleaner, CleanOptions, has_bfg, has_filter_repo
from gitsecret.scanner import ScanOptions
from tests.test_flux import (
    CLEANED_LOCAL_ENV,
    ENV_V2,
    HAS_FILTER_REPO,
    HAS_GIT,
    LOCAL_ENV,
    VALUES,
    WEB_ENV,
    _FlowRepoMixin,
)
from tests.test_scanner import _git


def _completed(code):
    return subprocess.CompletedProcess([], code)


class ToolCheckTest(unittest.TestCase):
    """has_filter_repo and has_bfg: the tool is there when it runs and exits
    with status 0. git answers "filter-repo is not a git command" with
    status 1, and the old code took any answer for a yes."""

    def check(self, func, effects):
        """(result of func, the commands it ran) with subprocess.run
        answering effects in turn."""
        with mock.patch.object(cleaner.subprocess, "run", side_effect=effects) as run:
            got = func()
        return got, [call.args[0] for call in run.call_args_list]

    def test_has_filter_repo_needs_exit_status_0(self):
        cases = (
            ("exit 0", [_completed(0)], True),
            ("exit 1", [_completed(1)], False),
            ("not installed", [FileNotFoundError("git")], False),
            ("cannot be run", [PermissionError("git")], False),
            ("timeout", [subprocess.TimeoutExpired(["git"], 5)], False),
        )
        for name, effects, want in cases:
            with self.subTest(name):
                got, commands = self.check(has_filter_repo, effects)
                self.assertEqual(want, got)
                self.assertEqual([["git", "filter-repo", "--version"]], commands)

    def test_has_bfg_needs_exit_status_0(self):
        bfg = ["bfg", "--version"]
        java = ["java", "-jar", cleaner._BFG_JAR, "--version"]
        cases = (
            ("bfg exits 0", [_completed(0)], True, [bfg]),
            ("both exit 1", [_completed(1), _completed(1)], False, [bfg, java]),
            ("no bfg, java exits 1", [FileNotFoundError("bfg"), _completed(1)], False, [bfg, java]),
            (
                "neither installed",
                [FileNotFoundError("bfg"), FileNotFoundError("java")],
                False,
                [bfg, java],
            ),
            ("no bfg, java exits 0", [FileNotFoundError("bfg"), _completed(0)], True, [bfg, java]),
            (
                "bfg times out, java exits 1",
                [subprocess.TimeoutExpired(["bfg"], 5), _completed(1)],
                False,
                [bfg, java],
            ),
        )
        for name, effects, want, commands in cases:
            with self.subTest(name):
                got, ran = self.check(has_bfg, effects)
                self.assertEqual(want, got)
                self.assertEqual(commands, ran)

    def test_the_bfg_jar_is_an_absolute_path(self):
        # has_bfg runs where the program was started, the clean in the
        # repository: both need the same file.
        self.assertTrue(os.path.isabs(cleaner._BFG_JAR))
        self.assertEqual("bfg.jar", os.path.basename(cleaner._BFG_JAR))
        self.assertTrue(os.path.isabs(cleaner._default_bfg_jar()))

    def test_the_module_imports_from_a_deleted_directory(self):
        # The jar path is computed when the module is imported. Started from
        # a directory that was deleted, os.getcwd raises FileNotFoundError
        # (an OSError): it must not break the import.
        with mock.patch.object(os, "getcwd", side_effect=FileNotFoundError("cwd")):
            self.assertEqual("bfg.jar", cleaner._default_bfg_jar())


class StatusPathsTest(unittest.TestCase):
    """_status_paths reads "git status --porcelain=v1 -z", no git."""

    def test_every_path_is_listed_a_rename_with_both(self):
        output = b" M README.md\0M  staged.txt\0R  new.env\0old.env\0D  gone.txt\0"
        self.assertEqual(
            ["README.md", "staged.txt", "new.env", "old.env", "gone.txt"],
            cleaner._status_paths(output),
        )

    def test_nothing_is_nothing(self):
        self.assertEqual([], cleaner._status_paths(b""))

    def test_a_path_with_a_space_and_a_non_ascii_character(self):
        self.assertEqual(
            ["dir/a b\u00e9.txt"],
            cleaner._status_paths(" M dir/a b\u00e9.txt\0".encode("utf-8")),
        )

    def test_only_a_deletion_from_the_index_is_a_staged_deletion(self):
        # "D " is git rm (--cached); " D" is a file gone from the work tree
        # only, "MD" a staged change, "R " a rename (its source follows).
        output = b"D  a.env\0 D b.env\0MD c.env\0R  new.env\0old.env\0D  dir/d.env\0"
        self.assertEqual(["a.env", "dir/d.env"], cleaner._staged_deletions(output))

    def test_no_staged_deletion(self):
        self.assertEqual([], cleaner._staged_deletions(b""))
        self.assertEqual([], cleaner._staged_deletions(b" M README.md\0"))


class HiddenPathsTest(unittest.TestCase):
    """_hidden_paths reads "git ls-files -v -z", no git."""

    def test_assume_unchanged_and_skip_worktree_files_are_listed(self):
        output = b"H a.txt\0h b.txt\0S c.txt\0s d.txt\0M e.txt\0"
        self.assertEqual(["b.txt", "c.txt", "d.txt"], cleaner._hidden_paths(output))

    def test_nothing_is_nothing(self):
        self.assertEqual([], cleaner._hidden_paths(b""))


@unittest.skipIf(not HAS_GIT, "git not available")
class CleanRefusalTest(_FlowRepoMixin, unittest.TestCase):
    """Before it rewrites history, Cleaner.clean refuses, with a message and
    before anything is touched (no backup branch, no tool run), what the
    rewrite would damage: a tracked file with uncommitted changes that the
    clean does not rewrite (git-filter-repo ends with git reset --hard),
    stash entries, other worktrees, an operation in progress, files git
    status hides. Every refusal runs with filter-repo and needs none: it
    comes before any tool."""

    def setUp(self):
        self.make_flow_repo()
        self.commit_text("README.md", "hello\n", "add readme")
        out = self.out_path("secrets.json")
        tui.run_scan(self.scanner, self.repo, "full", "both", out, ScanOptions())
        self.loaded = tui.load_scan_file(out)  # .env, web/.env; README.md is not listed

    def snapshot(self):
        return (
            _git(self.repo, "for-each-ref").stdout,
            _git(self.repo, "log", "--all", "-p").stdout,
            _git(self.repo, "stash", "list").stdout,
            _git(self.repo, "worktree", "list", "--porcelain").stdout,
            self.status(),
            tuple(self.read_bytes(n) for n in (".env", "web/.env", "README.md")),
        )

    def assert_refused(self, *expected, source=None):
        loaded = self.loaded if source is None else dataclasses.replace(self.loaded, source=source)
        before = self.snapshot()
        result = Cleaner().clean(
            self.repo, loaded.secrets, tui.clean_options(loaded, "filter-repo", dry_run=False)
        )
        self.assertFalse(result.success, result.message)
        self.assertTrue(result.message.startswith("Cannot clean history: "), result.message)
        for text in expected:
            self.assertIn(text, result.message)
        self.assertEqual([], [v for v in VALUES if v in result.message])
        self.assertEqual("", result.backup_branch)
        self.assertEqual("", _git(self.repo, "branch", "--list", "backup-before-clean-*").stdout)
        self.assertEqual(before, self.snapshot())
        return result

    def test_a_modified_file_outside_the_list_is_refused(self):
        self.write_text("README.md", "hello world\n")
        r = self.assert_refused("README.md", "uncommitted", "Commit them first")
        self.assertNotIn("stash", r.message.lower())

    def test_a_staged_change_outside_the_list_is_refused(self):
        self.write_text("README.md", "hello world\n")
        _git(self.repo, "add", "README.md")
        r = self.assert_refused("README.md", "uncommitted", "Commit them first")
        self.assertNotIn("stash", r.message.lower())

    def test_a_history_only_clean_refuses_a_dirty_listed_file(self):
        # Source "history" rewrites no current file: the change to .env
        # would be discarded by the reset, not cleaned and put back.
        self.write_text(".env", LOCAL_ENV)
        self.assert_refused(".env", "uncommitted", source="history")

    def test_stash_entries_are_refused(self):
        # The stash is in the temporary test repository.
        self.write_text("README.md", "stashed\n")
        _git(self.repo, "stash", "push", "-q", "-m", "keep me")
        self.assertIn("keep me", _git(self.repo, "stash", "list").stdout)
        self.assert_refused("stash entries", "Apply or drop your stash entries first")

    def test_another_worktree_is_refused(self):
        other = os.path.join(os.path.dirname(self.out_path("unused")), "other")
        _git(self.repo, "worktree", "add", "-q", "-b", "side", other)
        self.assert_refused("2 worktrees", "git worktree remove")

    def test_an_operation_in_progress_is_refused(self):
        # The very file or directory git looks for: it keeps this check
        # apart from the uncommitted-change refusal a real conflicting merge
        # would also trigger.
        head = _git(self.repo, "rev-parse", "HEAD").stdout
        # sequencer/ is what a cherry-pick or revert of several commits
        # leaves between two steps, with no CHERRY_PICK_HEAD or REVERT_HEAD;
        # BISECT_LOG is what git bisect start writes.
        cases = (
            ("MERGE_HEAD", "merge", "git merge --abort"),
            ("CHERRY_PICK_HEAD", "cherry-pick", "git cherry-pick --abort"),
            ("REVERT_HEAD", "revert", "git revert --abort"),
            ("rebase-merge", "rebase", "git rebase --abort"),
            ("rebase-apply", "rebase or git am", "git am --abort"),
            ("sequencer", "cherry-pick or revert", "git revert --continue or --abort"),
            ("BISECT_LOG", "bisect", "git bisect reset"),
        )
        for name, operation, hint in cases:
            with self.subTest(name=name):
                path = os.path.join(self.repo, ".git", name)
                if name in ("rebase-merge", "rebase-apply", "sequencer"):
                    os.mkdir(path)
                else:
                    with open(path, "w", encoding="ascii") as f:
                        f.write(head)
                try:
                    self.assert_refused("a %s is in progress" % operation, hint)
                finally:
                    if os.path.isdir(path):
                        os.rmdir(path)
                    else:
                        os.remove(path)

    def test_an_assume_unchanged_file_is_refused(self):
        _git(self.repo, "update-index", "--assume-unchanged", "README.md")
        self.write_text("README.md", "hello world\n")
        self.assertNotIn("README.md", self.status())  # git status hides the change
        self.assert_refused("README.md", "assume-unchanged")

    def test_a_skip_worktree_file_is_refused(self):
        _git(self.repo, "update-index", "--skip-worktree", "README.md")
        self.write_text("README.md", "hello world\n")
        self.assertNotIn("README.md", self.status())  # git status hides the change
        self.assert_refused("README.md", "skip-worktree")

    def test_a_current_only_clean_is_not_refused(self):
        # Source "current" only rewrites the listed files in place: it never
        # resets the work tree, other uncommitted work is not at risk.
        self.write_text("README.md", "hello world\n")
        loaded = dataclasses.replace(self.loaded, source="current")
        result = Cleaner().clean(
            self.repo, loaded.secrets, tui.clean_options(loaded, "filter-repo", dry_run=False)
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual("hello world\n", self.read_text("README.md"))
        for name in (".env", "web/.env"):
            self.assertEqual([], [v for v in VALUES if v in self.read_text(name)], name)

    def test_a_dry_run_is_not_checked(self):
        # A dry run stops before any check, so it can preview a clean the
        # real run would refuse.
        self.write_text("README.md", "hello world\n")
        before = self.snapshot()
        result = Cleaner().clean(
            self.repo, self.loaded.secrets, tui.clean_options(self.loaded, "filter-repo", dry_run=True)
        )
        self.assertTrue(result.success, result.message)
        self.assertTrue(result.dry_run)
        self.assertEqual(before, self.snapshot())


@unittest.skipIf(not HAS_GIT, "git not available")
class DetachedHeadTest(_FlowRepoMixin, unittest.TestCase):
    """A detached HEAD is refused, before anything is touched, for the tools
    that leave it on the old commits (filter-branch, BFG): the secrets would
    stay reachable from HEAD. git-filter-repo moves it to the new history, so
    it is not refused. The refusal needs no tool: it comes before any."""

    def setUp(self):
        self.make_flow_repo()
        self.loaded = self.scan_and_load("full")
        _git(self.repo, "checkout", "-q", "--detach")
        self.assertEqual(1, self.symbolic_ref_status())

    def symbolic_ref_status(self):
        return subprocess.run(
            ["git", "symbolic-ref", "-q", "HEAD"], cwd=self.repo,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode

    def snapshot(self):
        return (
            _git(self.repo, "for-each-ref").stdout,
            _git(self.repo, "rev-parse", "HEAD").stdout,
            _git(self.repo, "log", "--all", "-p").stdout,
            self.status(),
            tuple(self.read_bytes(n) for n in (".env", "web/.env")),
        )

    def test_filter_branch_and_bfg_are_refused_and_nothing_changes(self):
        for tool in ("filter-branch", "bfg"):
            with self.subTest(tool=tool):
                before = self.snapshot()
                result = Cleaner().clean(
                    self.repo, self.loaded.secrets,
                    tui.clean_options(self.loaded, tool, dry_run=False),
                )
                self.assertFalse(result.success, result.message)
                self.assertTrue(result.message.startswith("Cannot clean history: "), result.message)
                self.assertIn("HEAD is detached", result.message)
                self.assertIn(tool + " would leave it on the old commits", result.message)
                self.assertIn("git switch <branch>", result.message)
                self.assertEqual([], [v for v in VALUES if v in result.message])
                self.assertEqual("", result.backup_branch)
                self.assertEqual(
                    "", _git(self.repo, "branch", "--list", "backup-before-clean-*").stdout
                )
                self.assertEqual(before, self.snapshot())
                self.assertEqual(1, self.symbolic_ref_status())

    def test_the_check_refuses_every_tool_but_filter_repo(self):
        cleaner_ = Cleaner()
        for tool in ("filter-branch", "bfg"):
            with self.subTest(tool=tool):
                with self.assertRaises(cleaner._CleanRefused) as raised:
                    cleaner_._check_head_attached(self.repo, tool)
                self.assertIn("HEAD is detached", str(raised.exception))
        cleaner_._check_head_attached(self.repo, "filter-repo")  # does not raise

    def test_an_attached_head_is_not_refused(self):
        _git(self.repo, "checkout", "-q", "-")
        self.assertEqual(0, self.symbolic_ref_status())
        for tool in ("filter-branch", "bfg", "filter-repo"):
            with self.subTest(tool=tool):
                Cleaner()._check_head_attached(self.repo, tool)  # does not raise

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_filter_repo_cleans_a_detached_head(self):
        self.clean_like_the_menu(self.loaded, "filter-repo")  # success, no secret in git log --all -p
        head =_git(self.repo, "show", "HEAD:.env").stdout
        self.assertEqual([], [v for v in VALUES if v in head])
        self.assertIn("***REMOVED***", head)


@unittest.skipIf(not HAS_GIT, "git not available")
@unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
class FilterRepoMarkerTest(_FlowRepoMixin, unittest.TestCase):
    """A filter-repo/already_ran left in the git directory by a previous run
    (older than a day: filter-repo asks on stdin whether to continue it,
    and a clean has none to answer) does not stop the clean."""

    def setUp(self):
        self.make_flow_repo()
        self.loaded = self.scan_and_load("full")
        self.marker = os.path.join(self.repo, ".git", "filter-repo", "already_ran")
        os.makedirs(os.path.dirname(self.marker))
        with open(self.marker, "w", encoding="ascii") as f:
            f.write("")
        self.two_days_ago = time.time() - 2 * 24 * 3600
        os.utime(self.marker, (self.two_days_ago, self.two_days_ago))

    def test_an_old_marker_does_not_stop_the_clean(self):
        self.clean_like_the_menu(self.loaded, "filter-repo")  # no secret in git log --all -p
        # The marker is not the old one any more (gone, or written again by
        # this run).
        if os.path.lexists(self.marker):
            self.assertGreater(os.stat(self.marker).st_mtime, self.two_days_ago + 24 * 3600)


@unittest.skipIf(not HAS_GIT, "git not available")
class NotARepositoryTest(_FlowRepoMixin, unittest.TestCase):
    """A directory that is not in a git repository is refused, with a
    message, before a backup branch or a tool."""

    def test_a_directory_that_is_not_a_repository_is_refused(self):
        self.make_flow_repo()
        loaded = self.scan_and_load("full")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # git must not find a repository above the temp directory.
        patcher = mock.patch.dict(
            os.environ, {"GIT_CEILING_DIRECTORIES": os.path.dirname(os.path.realpath(tmp.name))}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        result = Cleaner().clean(
            tmp.name, loaded.secrets, tui.clean_options(loaded, "filter-repo", dry_run=False)
        )
        self.assertFalse(result.success)
        self.assertTrue(result.message.startswith("Cannot clean history: "), result.message)
        self.assertIn("is not a git work tree", result.message)
        self.assertEqual("", result.backup_branch)
        self.assertEqual([], os.listdir(tmp.name))


@unittest.skipIf(not HAS_GIT, "git not available")
class FailedRewriteTest(_FlowRepoMixin, unittest.TestCase):
    """History first, the current files only when it succeeded: when the
    tool fails the current files are left as they were, uncommitted changes
    of a listed file included. Before, the files were rewritten first."""

    def setUp(self):
        self.make_flow_repo()
        self.loaded = self.scan_and_load("full")

    def clean(self):
        return Cleaner().clean(
            self.repo,
            self.loaded.secrets,
            tui.clean_options(self.loaded, "filter-repo", dry_run=False),
        )

    def failing_clean(self):
        with mock.patch.object(
            Cleaner,
            "_clean_with_filter_repo",
            side_effect=subprocess.CalledProcessError(1, ["git", "filter-repo"]),
        ):
            result = self.clean()
        self.assertFalse(result.success)
        self.assertIn("Failed to clean history with filter-repo", result.message)
        self.assertIn("The current files were not changed", result.message)
        self.assertNotIn("may have been rewritten", result.message)
        return result

    def test_the_current_files_are_left_as_they_were(self):
        status = self.status()
        self.failing_clean()
        self.assertEqual(ENV_V2.encode("utf-8"), self.read_bytes(".env"))
        self.assertEqual(WEB_ENV.encode("utf-8"), self.read_bytes("web/.env"))
        self.assertEqual(status, self.status())

    def test_uncommitted_changes_of_a_listed_file_are_kept(self):
        self.write_text(".env", LOCAL_ENV)
        self.loaded = self.scan_and_load("full")
        status = self.status()
        self.assertIn(" M .env", status)
        self.failing_clean()
        self.assertEqual(LOCAL_ENV.encode("utf-8"), self.read_bytes(".env"))
        self.assertEqual(status, self.status())

    def test_a_staged_deletion_is_kept_when_the_tool_fails(self):
        # git rm --cached .env: the reset before the tool puts .env back in
        # the index, the put-back must take it out again.
        _git(self.repo, "rm", "-q", "--cached", ".env")
        status = self.status()
        self.assertIn("D  .env", status)
        self.failing_clean()
        self.assertEqual(ENV_V2.encode("utf-8"), self.read_bytes(".env"))
        self.assertEqual(status, self.status())

    def test_a_failure_after_the_tool_ran_says_history_may_have_been_rewritten(self):
        with mock.patch.object(Cleaner, "_clean_with_filter_repo", return_value=None):
            with mock.patch.object(
                Cleaner,
                "_settle_work_tree",
                side_effect=subprocess.CalledProcessError(128, ["git", "reset", "-q", "--hard"]),
            ):
                result = self.clean()
        self.assertFalse(result.success)
        self.assertIn("filter-repo ran, but the step after it failed", result.message)
        self.assertIn("History may have been rewritten", result.message)
        self.assertIn("git status", result.message)
        self.assertNotIn("were not changed", result.message)
        self.assertEqual(0, result.files_modified)
        self.assertEqual(ENV_V2.encode("utf-8"), self.read_bytes(".env"))

    def test_a_tool_that_fails_after_it_moved_a_ref_says_history_may_have_been_rewritten(self):
        # git-filter-repo rewrites the refs, then runs its own reset, reflog
        # expire and gc: when one of them fails the tool exits non-zero,
        # after the rewrite. A ref that moved tells it from a tool that
        # failed before it changed anything.
        def moves_a_ref_then_fails(*args):
            _git(self.repo, "branch", "rewritten")
            raise subprocess.CalledProcessError(128, ["git", "filter-repo"])

        with mock.patch.object(
            Cleaner, "_clean_with_filter_repo", side_effect=moves_a_ref_then_fails
        ):
            result = self.clean()
        self.assertFalse(result.success)
        self.assertIn("filter-repo failed after it started to rewrite history", result.message)
        self.assertIn("History may have been rewritten", result.message)
        self.assertIn("git log --all", result.message)
        self.assertNotIn("were not changed", result.message)
        self.assertEqual(ENV_V2.encode("utf-8"), self.read_bytes(".env"))


@unittest.skipIf(not HAS_GIT, "git not available")
class StagedDeletionTest(_FlowRepoMixin, unittest.TestCase):
    """A listed file staged for deletion stays staged for deletion.
    git rm --cached .env, the usual way to stop tracking it, leaves the file
    in the work tree: the history rewrite puts it back in the index (git
    reset --hard), and left alone the file would be tracked again, silently.
    git rm .env (the file removed from the work tree too) must not come back
    as an unstaged deletion either. The status of the work tree, ignored and
    untracked files included, is the same before and after the clean (see
    clean_like_the_menu)."""

    def setUp(self):
        self.make_flow_repo()
        self.loaded = self.scan_and_load("full")  # .env and web/.env are listed

    def check_cached(self, tool):
        _git(self.repo, "rm", "-q", "--cached", ".env")
        self.assertIn("D  .env", self.status())
        self.clean_like_the_menu(self.loaded, tool)
        # Still staged for deletion, and the file, cleaned, still there.
        self.assertIn("D  .env", self.status())
        self.assertEqual("", _git(self.repo, "ls-files", ".env").stdout)
        self.assertEqual(
            "DB_PASSWORD=***REMOVED***\nAPI_KEY=***REMOVED***\nSECRET_TOKEN=***REMOVED***\n",
            self.read_text(".env"),
        )

    def check_removed(self, tool):
        _git(self.repo, "rm", "-q", ".env")
        self.assertIn("D  .env", self.status())
        self.clean_like_the_menu(self.loaded, tool, files=("web/.env",))
        self.assertIn("D  .env", self.status())
        self.assertIsNone(self.read_bytes(".env"))

    def test_filter_branch_keeps_a_file_untracked(self):
        self.check_cached("filter-branch")

    def test_filter_branch_keeps_a_removed_file_removed(self):
        self.check_removed("filter-branch")

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_filter_repo_keeps_a_file_untracked(self):
        self.check_cached("filter-repo")

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_filter_repo_keeps_a_removed_file_removed(self):
        self.check_removed("filter-repo")

    def test_a_name_with_glob_characters_is_taken_literally(self):
        # git rm --cached a[1].env would match a1.env, not a[1].env.
        self.commit_text("a[1].env", "API_KEY=BracketKey123\n", "add a bracket env")
        self.commit_text("a1.env", "API_KEY=OtherKey456\n", "add a1 env")
        loaded = self.scan_and_load("full")
        self.assertIn("a[1].env", loaded.file_paths)
        _git(self.repo, "--literal-pathspecs", "rm", "-q", "--cached", "--", "a[1].env")
        before = self.status()
        self.assertEqual("a1.env\n", _git(self.repo, "ls-files", "a1.env").stdout)
        result = Cleaner().clean(
            self.repo, loaded.secrets, tui.clean_options(loaded, "filter-branch", dry_run=False)
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual(before, self.status())
        self.assertEqual("a1.env\n", _git(self.repo, "ls-files", "a1.env").stdout)


@unittest.skipIf(not HAS_GIT, "git not available")
class CurrentFilesCheckTest(_FlowRepoMixin, unittest.TestCase):
    """After the current-file step, Cleaner.clean reads the files again and
    fails, naming files and never values, when a secret is still in one. The
    step is patched to do nothing."""

    def setUp(self):
        self.make_flow_repo()

    def clean_without_the_file_step(self, loaded, tool):
        with mock.patch.object(Cleaner, "_clean_current_files", return_value=(0, [])):
            result = Cleaner().clean(
                self.repo, loaded.secrets, tui.clean_options(loaded, tool, dry_run=False)
            )
        self.assertFalse(result.success, result.message)
        self.assertEqual(0, result.secrets_removed)
        self.assertEqual([], [v for v in VALUES + ["WorkTree99!"] if v in result.message])
        return result

    def test_a_current_clean_that_leaves_a_secret_fails(self):
        loaded = dataclasses.replace(self.scan_and_load("full"), source="current")
        r = self.clean_without_the_file_step(loaded, "filter-repo")
        self.assertEqual(
            "The secrets could not be removed from 2 current file(s): .env, web/.env",
            r.message,
        )

    def test_a_history_clean_that_leaves_a_secret_in_a_current_file_fails(self):
        # filter-branch: it needs only git. History was rewritten, web/.env
        # came back clean from the rewritten HEAD, and .env got its
        # uncommitted content back, secrets included.
        self.write_text(".env", LOCAL_ENV)
        loaded = self.scan_and_load("full")
        r = self.clean_without_the_file_step(loaded, "filter-branch")
        self.assertIn(
            "History was cleaned with filter-branch, but the secrets could not be "
            "removed from 1 current file(s): .env",
            r.message,
        )
        self.assertNotIn("web/.env", r.message)


@unittest.skipIf(not HAS_GIT, "git not available")
@unittest.skipIf(os.name == "nt" or not hasattr(os, "symlink"), "no symbolic links")
class SymlinkTest(_FlowRepoMixin, unittest.TestCase):
    """A symbolic link is never written through: its target may be a file
    outside the repository, and the clean would overwrite it. .env is
    committed as a link to such a file. filter-branch: it needs only git."""

    OUTSIDE = "OUTSIDE FILE, must stay as is\n"

    def setUp(self):
        self.init_repo()
        self.commit_readme()
        self.outside = self.out_path("outside.txt")
        self.write_outside(self.OUTSIDE)
        os.symlink(self.outside, os.path.join(self.repo, ".env"))
        _git(self.repo, "add", "-f", ".env")
        _git(self.repo, "commit", "-q", "-m", "link the env")

    def write_outside(self, text):
        with open(self.outside, "w", encoding="utf-8") as f:
            f.write(text)

    def read_outside(self):
        with open(self.outside, encoding="utf-8") as f:
            return f.read()

    def clean(self, source, secrets):
        return Cleaner().clean(
            self.repo,
            secrets,
            CleanOptions(
                tool="filter-branch", source=source, file_paths={".env": True}, force=True
            ),
        )

    def test_a_file_that_replaced_the_link_is_not_written_through_it(self):
        # status " T .env": a regular file, the user's, where HEAD has the
        # link. The rewrite puts the link back (git reset --hard); the
        # put-back must replace it, not write to its target.
        os.remove(os.path.join(self.repo, ".env"))
        self.write_text(".env", "DB_PASSWORD=Local333\nKEEP=me\n")
        before = self.status()
        self.assertIn(" T .env", before)
        result = self.clean("both", ["Local333"])
        self.assertTrue(result.success, result.message)
        self.assertEqual(1, result.files_modified)
        self.assertEqual(self.OUTSIDE, self.read_outside())
        self.assertFalse(os.path.islink(os.path.join(self.repo, ".env")))
        self.assertEqual("DB_PASSWORD=***REMOVED***\nKEEP=me\n", self.read_text(".env"))
        self.assertEqual(before, self.status())

    def test_a_tracked_link_is_left_alone_by_a_current_clean(self):
        # The scan reads through the link, and lists .env.
        self.write_outside("DB_PASSWORD=Outside444\n")
        result = self.clean("current", ["Outside444"])
        self.assertTrue(result.success, result.message)
        self.assertEqual(0, result.files_modified)
        self.assertTrue(os.path.islink(os.path.join(self.repo, ".env")))
        self.assertEqual("DB_PASSWORD=Outside444\n", self.read_outside())

    def test_a_tracked_link_is_left_alone_by_a_history_and_current_clean(self):
        self.write_outside("DB_PASSWORD=Outside444\n")
        result = self.clean("both", ["Outside444"])
        self.assertTrue(result.success, result.message)
        self.assertEqual(0, result.files_modified)
        self.assertTrue(os.path.islink(os.path.join(self.repo, ".env")))
        self.assertEqual("DB_PASSWORD=Outside444\n", self.read_outside())


@unittest.skipIf(not HAS_GIT, "git not available")
class UncommittedCopyTest(_FlowRepoMixin, unittest.TestCase):
    """The uncommitted content of a listed file is also written, outside the
    repository, to a directory of its own: the reset before the tool wipes it
    from the work tree, and a process that is stopped, or a content that
    cannot be put back, would otherwise lose the only copy, in memory. The
    tools are simulated; filter-branch is the tool of the options."""

    def setUp(self):
        self.make_flow_repo()
        self.write_text(".env", LOCAL_ENV)  # not committed
        self.loaded = self.scan_and_load("full")
        self.copies = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            if os.path.basename(path).startswith("gitsecret-uncommitted-"):
                self.copies.append(path)
                self.addCleanup(shutil.rmtree, path, ignore_errors=True)
            return path

        patcher = mock.patch.object(tempfile, "mkdtemp", side_effect=recording_mkdtemp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def clean(self):
        return Cleaner().clean(
            self.repo,
            self.loaded.secrets,
            tui.clean_options(self.loaded, "filter-branch", dry_run=False),
        )

    def test_the_copy_is_there_while_the_tool_runs_and_gone_after(self):
        seen = {}

        def tool(work_dir, secrets, opts, tmp_dir):
            self.assertEqual(1, len(self.copies))
            copy = self.copies[0]
            seen["mode"] = stat.S_IMODE(os.stat(copy).st_mode)
            seen["copy"] = self.read_copy(copy, ".env")
            seen["work tree"] = self.read_bytes(".env")
            repo = os.path.realpath(self.repo)
            seen["outside"] = os.path.commonpath([repo, os.path.realpath(copy)]) != repo

        with mock.patch.object(Cleaner, "_clean_with_filter_branch", side_effect=tool):
            result = self.clean()
        self.assertTrue(result.success, result.message)
        self.assertEqual(LOCAL_ENV.encode("utf-8"), seen["copy"])
        # The reset had wiped it from the work tree.
        self.assertEqual(ENV_V2.encode("utf-8"), seen["work tree"])
        self.assertTrue(seen["outside"])
        if os.name == "posix":
            self.assertEqual(0o700, seen["mode"])
        self.assertEqual(1, len(self.copies))
        self.assertFalse(os.path.exists(self.copies[0]))
        self.assertEqual(CLEANED_LOCAL_ENV.encode("utf-8"), self.read_bytes(".env"))

    @staticmethod
    def read_copy(copy, name):
        with open(os.path.join(copy, name), "rb") as f:
            return f.read()

    def test_a_content_that_could_not_be_put_back_is_kept_and_its_place_given(self):
        with mock.patch.object(Cleaner, "_clean_with_filter_branch", return_value=None):
            with mock.patch.object(Cleaner, "_put_back", return_value=[".env"]):
                result = self.clean()
        self.assertFalse(result.success)
        self.assertEqual(1, len(self.copies))
        copy = self.copies[0]
        self.assertIn("could not be put back: .env", result.message)
        self.assertIn(copy, result.message)
        self.assertEqual(LOCAL_ENV.encode("utf-8"), self.read_copy(copy, ".env"))
        self.assertEqual([], [v for v in VALUES + ["WorkTree99!"] if v in result.message])

    def test_a_copy_that_cannot_be_written_stops_the_clean_before_the_reset(self):
        with mock.patch.object(Cleaner, "_clean_with_filter_branch") as tool:
            with mock.patch.object(
                Cleaner, "_keep_copy", side_effect=OSError(28, "No space left on device")
            ):
                result = self.clean()
        self.assertFalse(result.success)
        self.assertIn("Failed to clean history with filter-branch", result.message)
        self.assertIn("The current files were not changed", result.message)
        tool.assert_not_called()
        self.assertEqual(LOCAL_ENV.encode("utf-8"), self.read_bytes(".env"))

    def check_signal(self, name):
        signum = getattr(signal, name, None)
        if signum is None or os.name == "nt":
            self.skipTest(name + " does not exist here")
        if signal.getsignal(signum) == signal.SIG_IGN:
            self.skipTest(name + " is ignored")

        def unhandled(number, frame):
            raise AssertionError(name + " reached the process: the clean did not take it")

        self.addCleanup(signal.signal, signum, signal.signal(signum, unhandled))

        def tool(*args):
            os.kill(os.getpid(), signum)

        with mock.patch.object(Cleaner, "_clean_with_filter_branch", side_effect=tool):
            with self.assertRaises(SystemExit) as raised:
                self.clean()
        self.assertEqual(128 + signum, raised.exception.code)
        # The content was put back before the process ended, and the copy removed.
        self.assertEqual(LOCAL_ENV.encode("utf-8"), self.read_bytes(".env"))
        self.assertEqual(1, len(self.copies))
        self.assertFalse(os.path.exists(self.copies[0]))
        # The signal is left as the clean found it.
        self.assertIs(unhandled, signal.getsignal(signum))

    def test_sigterm_puts_the_content_back_before_the_process_ends(self):
        self.check_signal("SIGTERM")

    def test_sighup_puts_the_content_back_before_the_process_ends(self):
        self.check_signal("SIGHUP")


@unittest.skipIf(not HAS_GIT, "git not available")
class OldGitTest(_FlowRepoMixin, unittest.TestCase):
    """git before 2.36 has no "git worktree list -z" (Ubuntu 22.04 ships
    2.34, Debian 11 2.30): the clean, filter-branch included, was refused."""

    def test_a_clean_does_not_need_git_worktree_list_z(self):
        self.make_flow_repo()
        loaded = self.scan_and_load("full")
        real_run = subprocess.run

        def old_git(cmd, **kwargs):
            if list(cmd[:3]) == ["git", "worktree", "list"] and "-z" in cmd:
                raise subprocess.CalledProcessError(
                    129, cmd, stderr=b"error: unknown switch `z'\n"
                )
            return real_run(cmd, **kwargs)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=old_git):
            result = Cleaner().clean(
                self.repo, loaded.secrets, tui.clean_options(loaded, "filter-branch", dry_run=False)
            )
        self.assertTrue(result.success, result.message)


@unittest.skipIf(not HAS_GIT, "git not available")
class SecretOrderTest(_FlowRepoMixin, unittest.TestCase):
    """clean() gives the history tools the longest secret first, whatever
    the order of the caller: "abc" before "abcdef" leaves "def" in history.
    The loaders sort already; a direct caller may not."""

    def test_the_longest_secret_comes_first(self):
        self.make_flow_repo()
        with mock.patch.object(Cleaner, "_rewrite_history", return_value="") as rewrite:
            with mock.patch.object(Cleaner, "_expire_old_commits", return_value=""):
                result = Cleaner().clean(
                    self.repo,
                    ["abc", "abcdef", "abc"],
                    CleanOptions(tool="filter-repo", source="history", force=True),
                )
        self.assertTrue(result.success, result.message)
        # (work_dir, bare, tool, secrets, patterns, opts, saved)
        args = rewrite.call_args.args
        self.assertEqual(["abcdef", "abc"], args[3])
        self.assertEqual(["abcdef|abc"], args[4])
        self.assertEqual(2, result.secrets_removed)


class BfgCallTest(unittest.TestCase):
    """_clean_with_bfg: --no-blob-protection on a confirmed clean, the
    replacement file in the clean's temp directory, java runs the bfg.jar
    has_bfg looked at, and the .git.bfg-report BFG writes into the work tree
    is removed unless it was there before. BFG is not installed here: the
    call is simulated."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work_dir = work.name
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_dir = tmp.name
        self.calls = []
        self.replacements = None

    def run_bfg(self, bfg_missing=False):
        def fake_run(cmd, **kwargs):
            self.calls.append((list(cmd), kwargs.get("cwd")))
            if bfg_missing and cmd[0] == "bfg":
                raise FileNotFoundError(cmd[0])
            with open(cmd[cmd.index("--replace-text") + 1], encoding="utf-8") as f:
                self.replacements = f.read()
            os.makedirs(os.path.join(self.work_dir, ".git.bfg-report", "2026-12-18"), exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=fake_run):
            Cleaner()._clean_with_bfg(
                self.work_dir,
                ["Secret1Value", "Secret22Value"],
                CleanOptions(tool="bfg", force=True),
                self.tmp_dir,
            )

    def test_a_confirmed_clean_runs_bfg_without_blob_protection(self):
        self.run_bfg()
        replacements = os.path.join(self.tmp_dir, "bfg-replacements.txt")
        self.assertEqual(
            [(["bfg", "--replace-text", replacements, "--no-blob-protection", self.work_dir], self.work_dir)],
            self.calls,
        )
        self.assertEqual("Secret1Value\nSecret22Value\n", self.replacements)
        self.assertFalse(os.path.lexists(os.path.join(self.work_dir, ".git.bfg-report")))

    def test_java_runs_the_jar_has_bfg_looked_at(self):
        self.run_bfg(bfg_missing=True)
        self.assertEqual(2, len(self.calls))
        self.assertEqual(["java", "-jar", cleaner._BFG_JAR], self.calls[1][0][:3])
        self.assertEqual(self.work_dir, self.calls[1][1])
        self.assertFalse(os.path.lexists(os.path.join(self.work_dir, ".git.bfg-report")))

    def test_a_report_that_was_there_before_is_kept(self):
        os.mkdir(os.path.join(self.work_dir, ".git.bfg-report"))
        self.run_bfg()
        self.assertTrue(os.path.isdir(os.path.join(self.work_dir, ".git.bfg-report")))

    def test_the_report_is_removed_when_bfg_fails(self):
        def failing_run(cmd, **kwargs):
            os.makedirs(os.path.join(self.work_dir, ".git.bfg-report"))
            raise subprocess.CalledProcessError(1, cmd)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=failing_run):
            with self.assertRaises(subprocess.CalledProcessError):
                Cleaner()._clean_with_bfg(
                    self.work_dir, ["Secret1Value"], CleanOptions(tool="bfg"), self.tmp_dir
                )
        self.assertFalse(os.path.lexists(os.path.join(self.work_dir, ".git.bfg-report")))


class HistoryToolCallTest(unittest.TestCase):
    """The history tools run without a time limit. git filter-repo and git
    filter-branch are scripts git runs as child processes: on a timeout
    subprocess.run killed git only, and the orphaned child went on, rewrote
    HEAD and ran git reset --hard after the uncommitted changes were put
    back, so the clean reported that nothing had changed and they were lost.
    The calls are simulated."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work_dir = work.name
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_dir = tmp.name

    @property
    def git_dir(self):
        # What the fake "git rev-parse --absolute-git-dir" answers.
        return os.path.join(self.work_dir, ".git")

    def fake_rev_parse(self, cmd):
        """The answer to the git rev-parse that finds the git directory (not
        a call of a history tool: it is not recorded), None for any other
        command."""
        if list(cmd[:2]) == ["git", "rev-parse"]:
            self.assertEqual(["--absolute-git-dir"], list(cmd[2:]))
            return subprocess.CompletedProcess(cmd, 0, stdout=os.fsencode(self.git_dir) + b"\n")
        return None

    def calls_of(self, method, *args, force=True):
        calls = []

        def fake_run(cmd, **kwargs):
            answer = self.fake_rev_parse(cmd)
            if answer is not None:
                return answer
            calls.append((list(cmd), kwargs))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=fake_run):
            method(self.work_dir, *args, CleanOptions(force=force), self.tmp_dir)
        self.assertTrue(calls)
        return calls

    def assert_no_time_limit(self, calls):
        for cmd, kwargs in calls:
            self.assertIsNone(kwargs.get("timeout"), cmd)

    def test_filter_repo(self):
        # The whole command: --force on a confirmed clean (without it,
        # git-filter-repo refuses a repository that is not a fresh clone),
        # the replacement file in the temp directory, outside the repository,
        # the tool run in the work tree. The end-to-end tests that run the
        # real tool are skipped where git-filter-repo is not installed.
        calls = self.calls_of(Cleaner()._clean_with_filter_repo, ["Secret1Value"])
        replacements = os.path.join(self.tmp_dir, "replacements.txt")
        self.assertEqual(
            [["git", "filter-repo", "--replace-text", replacements, "--force"]],
            [cmd for cmd, _ in calls],
        )
        self.assertEqual(self.work_dir, calls[0][1].get("cwd"))
        self.assert_no_time_limit(calls)
        # No stdin: filter-repo can never wait on a prompt (it asks whether to
        # continue a previous run that is more than a day old).
        self.assertEqual(subprocess.DEVNULL, calls[0][1].get("stdin"))
        with open(replacements, encoding="utf-8") as f:
            self.assertEqual("regex:Secret1Value==>***REMOVED***\n", f.read())
        self.assertEqual([], os.listdir(self.work_dir))

    def make_marker(self):
        """A filter-repo/already_ran in the (fake) git directory; its path."""
        marker = os.path.join(self.git_dir, "filter-repo", "already_ran")
        os.makedirs(os.path.dirname(marker))
        with open(marker, "w", encoding="ascii") as f:
            f.write("")
        return marker

    def test_filter_repo_starts_a_new_run(self):
        # The marker of a previous run is gone when filter-repo starts: an old
        # one would make it ask on stdin, a recent one continue that run.
        marker = self.make_marker()
        seen = []

        def fake_run(cmd, **kwargs):
            answer = self.fake_rev_parse(cmd)
            if answer is not None:
                return answer
            seen.append((list(cmd[:2]), os.path.lexists(marker)))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=fake_run):
            Cleaner()._clean_with_filter_repo(
                self.work_dir, ["Secret1Value"], CleanOptions(force=True), self.tmp_dir
            )
        self.assertEqual([(["git", "filter-repo"], False)], seen)
        self.assertFalse(os.path.lexists(marker))

    def test_a_marker_that_cannot_be_removed_stops_before_filter_repo(self):
        # Any OSError but a missing file fails the clean (here a directory
        # cannot be removed like a file), as a failing tool does.
        marker = self.make_marker()
        os.remove(marker)
        os.mkdir(marker)
        seen = []

        def fake_run(cmd, **kwargs):
            answer = self.fake_rev_parse(cmd)
            if answer is not None:
                return answer
            seen.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=fake_run):
            with self.assertRaises(OSError):
                Cleaner()._clean_with_filter_repo(
                    self.work_dir, ["Secret1Value"], CleanOptions(force=True), self.tmp_dir
                )
        self.assertEqual([], seen)

    def test_filter_repo_without_force(self):
        # A dry run, or a caller that did not confirm, does not force.
        calls = self.calls_of(Cleaner()._clean_with_filter_repo, ["Secret1Value"], force=False)
        replacements = os.path.join(self.tmp_dir, "replacements.txt")
        self.assertEqual(
            [["git", "filter-repo", "--replace-text", replacements]],
            [cmd for cmd, _ in calls],
        )

    def test_filter_branch(self):
        calls = self.calls_of(Cleaner()._clean_with_filter_branch, ["Secret1Value"])
        self.assertEqual(["git", "filter-branch"], calls[0][0][:2])
        self.assert_no_time_limit(calls)

    def test_bfg(self):
        calls = self.calls_of(Cleaner()._clean_with_bfg, ["Secret1Value"])
        self.assertEqual("bfg", calls[0][0][0])
        self.assert_no_time_limit(calls)

    def test_bfg_through_java(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            if cmd[0] == "bfg":
                raise FileNotFoundError(cmd[0])
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=fake_run):
            Cleaner()._clean_with_bfg(
                self.work_dir, ["Secret1Value"], CleanOptions(force=True), self.tmp_dir
            )
        self.assertEqual(["bfg", "java"], [cmd[0] for cmd, _ in calls])
        self.assert_no_time_limit(calls)


@unittest.skipIf(not HAS_GIT, "git not available")
class GitGcTest(_FlowRepoMixin, unittest.TestCase):
    """The git gc that ends a history rewrite has no time limit either: it
    runs git repack as a child that a kill on a timeout would leave behind,
    and a big repository takes longer than 2 minutes. When the clean-up
    still fails, the message says history and files were cleaned, and what to
    run by hand. A reflog expire or gc that exits non-zero (a live
    .git/gc.pid makes gc exit 128) fails the clean, as the real git does it:
    the commands are run with a bad option. Both run as soon as history was
    rewritten, also when a current file cannot be cleaned. filter-branch: it
    needs only git."""

    def setUp(self):
        self.make_flow_repo()
        self.loaded = self.scan_and_load("full")

    def clean_spying_on_git(self, fail=None):
        """fail: "reflog" or "gc", the command that exits with a non-zero
        status (the real git, with an option it does not know)."""
        real_run = subprocess.run
        calls = []

        def spy(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            if fail == "gc" and list(cmd[:2]) == ["git", "gc"]:
                cmd = ["git", "gc", "--no-such-option"]
            elif fail == "reflog" and list(cmd[:3]) == ["git", "reflog", "expire"]:
                cmd = ["git", "reflog", "expire", "--no-such-option"]
            return real_run(cmd, **kwargs)

        with mock.patch.object(cleaner.subprocess, "run", side_effect=spy):
            result = Cleaner().clean(
                self.repo,
                self.loaded.secrets,
                tui.clean_options(self.loaded, "filter-branch", dry_run=False),
            )
        return result, calls

    def test_git_gc_and_filter_branch_have_no_time_limit(self):
        result, calls = self.clean_spying_on_git()
        self.assertTrue(result.success, result.message)
        for command in (["git", "filter-branch"], ["git", "gc"]):
            with self.subTest(command=command):
                found = [kwargs for cmd, kwargs in calls if cmd[:2] == command]
                self.assertEqual(1, len(found))
                self.assertIsNone(found[0].get("timeout"))

    def assert_cleaned_but_not_tidied(self, result):
        self.assertFalse(result.success)
        self.assertIn("git could not clean up after it", result.message)
        self.assertIn("non-zero exit status", result.message)
        self.assertIn("git reflog expire --expire=now --all", result.message)
        self.assertIn("git gc --prune=now", result.message)
        log = _git(self.repo, "log", "--all", "-p").stdout
        self.assertEqual([], [v for v in VALUES if v in log])
        for name in (".env", "web/.env"):
            self.assertEqual([], [v for v in VALUES if v in self.read_text(name)], name)

    def test_a_git_gc_that_fails_is_explained(self):
        result, _ = self.clean_spying_on_git(fail="gc")
        self.assert_cleaned_but_not_tidied(result)
        self.assertIn(
            "History was cleaned with filter-branch, and the current files too, "
            "but git could not clean up after it",
            result.message,
        )

    def test_a_git_reflog_expire_that_fails_is_explained(self):
        result, calls = self.clean_spying_on_git(fail="reflog")
        self.assert_cleaned_but_not_tidied(result)
        # No gc after a failed expiry: it would keep what the reflog holds.
        self.assertEqual([], [cmd for cmd, _ in calls if cmd[:2] == ["git", "gc"]])

    def test_the_clean_up_runs_when_a_current_file_cannot_be_cleaned(self):
        # Before, the clean returned first: with filter-branch the old
        # commits stayed reachable from the reflog (git log -g).
        with mock.patch.object(Cleaner, "_clean_current_files", return_value=(0, [".env"])):
            result, calls = self.clean_spying_on_git()
        self.assertFalse(result.success)
        self.assertEqual(
            "History was cleaned with filter-branch, but the secrets could not be "
            "removed from 1 current file(s): .env",
            result.message,
        )
        commands = [cmd[:3] for cmd, _ in calls]
        self.assertIn(["git", "reflog", "expire"], commands)
        self.assertIn(["git", "gc", "--prune=now"], commands)
        reflog = _git(self.repo, "log", "-g", "-p").stdout
        self.assertEqual([], [v for v in VALUES if v in reflog])

    def test_both_failures_are_told(self):
        with mock.patch.object(Cleaner, "_clean_current_files", return_value=(0, [".env"])):
            result, _ = self.clean_spying_on_git(fail="gc")
        self.assertFalse(result.success)
        self.assertIn(
            "but the secrets could not be removed from 1 current file(s): .env. "
            "Also, git could not clean up after it",
            result.message,
        )
        self.assertIn("git gc --prune=now", result.message)


if __name__ == "__main__":
    unittest.main()
