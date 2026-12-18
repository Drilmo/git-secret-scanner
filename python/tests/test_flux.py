"""End-to-end tests of the Python flow: Scan menu -> output file -> Analyze
-> Clean, on the repository of the v1.1.0 check: an upper-case .env
committed, then its password rotated, then a web/.env.

Before this fix the Full scan wrote no file, analyze_json and
load_secrets_from_json expected {"results": [...]} and read nothing from a
real scan, and the clean then reported "No secrets to clean" as a success.
git runs with GIT_CONFIG_GLOBAL=/dev/null (_isolate_git_env, via
init_repo, a mock.patch.dict(os.environ) undone by addCleanup):
git-filter-repo crashes on some global configurations, and it and the other
tools inherit os.environ from the cleaner.

The clean tests use tui.clean_options, the exact options the Clean menu
passes after its "yes" (no force=True of their own), on a repository that is
not a fresh clone: several commits, an annotated tag, work-tree changes.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from gitsecret import tui
from gitsecret.analyzer import Analyzer, AnalyzeOptions
from gitsecret.cleaner import (
    Cleaner,
    LoadSecretsResult,
    load_secrets_from_json,
    load_secrets_from_jsonl,
)
from gitsecret.config import default_config
from gitsecret.scanner import ScanOptions, ScanResult, Scanner, Secret, SecretValue
from tests.test_scanner import _TempRepoMixin, _git, _read_jsonl

ENV_V1 = "DB_PASSWORD=OldPass2023!\nAPI_KEY=abcd1234efgh\nSECRET_TOKEN=tok_9f8e7d6c\n"
ENV_V2 = "DB_PASSWORD=NewPass2024!\nAPI_KEY=abcd1234efgh\nSECRET_TOKEN=tok_9f8e7d6c\n"
WEB_ENV = "SMTP_PASSWORD=MailP4ss!\n"

# (file, key, value) of every value the scan must find: 4 secrets, 5 values.
FOUND = {
    (".env", "DB_PASSWORD", "OldPass2023!"),
    (".env", "DB_PASSWORD", "NewPass2024!"),
    (".env", "API_KEY", "abcd1234efgh"),
    (".env", "SECRET_TOKEN", "tok_9f8e7d6c"),
    ("web/.env", "SMTP_PASSWORD", "MailP4ss!"),
}
VALUES = sorted(value for _, _, value in FOUND)

# The ENV_V2 .env with a password that is only in the work tree (a local
# edit, not committed), and a line no keyword matches: it must survive.
LOCAL_ENV = ENV_V2.replace("NewPass2024!", "WorkTree99!") + "LOG_LEVEL=debug\n"
CLEANED_LOCAL_ENV = (
    "DB_PASSWORD=***REMOVED***\nAPI_KEY=***REMOVED***\n"
    "SECRET_TOKEN=***REMOVED***\nLOG_LEVEL=debug\n"
)

HAS_GIT = shutil.which("git") is not None
# shutil.which: no subprocess at import. "git filter-repo" finds the same
# git-filter-repo on PATH.
HAS_FILTER_REPO = shutil.which("git-filter-repo") is not None

# A full scan result as the Go TUI writes it: a value of the working tree
# has the "current" commit.
GO_SCAN = {
    "repository": ".",
    "branch": "--all + current files",
    "secretsFound": 2,
    "totalValues": 3,
    "secrets": [
        {
            "file": ".env",
            "key": "DB_PASSWORD",
            "type": "password",
            "changeCount": 2,
            "totalOccurrences": 3,
            "authors": ["Alice", "current"],
            "history": [
                {
                    "value": "OldPass2023!",
                    "maskedValue": "Ol********3!",
                    "commits": ["0123abcd", "4567ef01"],
                    "authors": ["Alice"],
                    "firstSeen": "2026-01-01T10:00:00+01:00",
                    "lastSeen": "2026-02-01T10:00:00Z",
                },
                {
                    "value": "NewPass2024!",
                    "maskedValue": "Ne********4!",
                    "commits": ["current"],
                    "authors": ["current"],
                    "firstSeen": "2026-03-01T10:00:00Z",
                    "lastSeen": "2026-03-01T10:00:00Z",
                },
            ],
        },
        {
            "file": "web/.env",
            "key": "SMTP_PASSWORD",
            "type": "password",
            "changeCount": 1,
            "totalOccurrences": 1,
            "authors": ["Alice"],
            "history": [
                {
                    "value": "MailP4ss!",
                    "maskedValue": "Ma*****s!",
                    "commits": ["0123abcd"],
                    "authors": ["Alice"],
                    "firstSeen": "2026-01-15T10:00:00Z",
                    "lastSeen": "2026-01-15T10:00:00Z",
                },
            ],
        },
    ],
    "scanDate": "2026-03-01T10:00:00Z",
}


def _scan_doc(branch, *commit_lists):
    """A scan result (ScanResult.to_dict() format) whose one secret has one
    value per list of commits."""
    history = [
        {
            "value": "Secret%dValue" % i,
            "maskedValue": "",
            "commits": commits,
            "authors": [],
            "firstSeen": "",
            "lastSeen": "",
        }
        for i, commits in enumerate(commit_lists)
    ]
    return {
        "repository": ".",
        "branch": branch,
        "secretsFound": 1,
        "totalValues": len(history),
        "secrets": [
            {
                "file": ".env",
                "key": "DB_PASSWORD",
                "type": "password",
                "changeCount": len(history),
                "totalOccurrences": 0,
                "authors": [],
                "history": history,
            }
        ],
        "scanDate": "",
    }


def _run_menu(workflow, answers):
    """Run a TUI workflow with these answers to its prompts and return what
    it printed. The user's pattern files are not read (load_auto)."""
    stdout = io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(tui, "_clear_screen"))
        stack.enter_context(
            mock.patch.object(tui, "load_auto", side_effect=default_config)
        )
        stack.enter_context(mock.patch("builtins.input", side_effect=list(answers)))
        stack.enter_context(contextlib.redirect_stdout(stdout))
        workflow()
    return stdout.getvalue()


class _TempFileMixin:
    """Files in a temp directory of their own, removed after the test."""

    def temp_path(self, name):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return os.path.join(tmp.name, name)

    def write_temp(self, name, text):
        path = self.temp_path(name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path


class _FlowRepoMixin(_TempRepoMixin):
    """The repository of the task, in the order of the task: an upper-case
    .env committed, then its password rotated, then a web/.env. An annotated
    tag v1 is on the second commit: the history tools must rewrite it too."""

    def make_flow_repo(self):
        self.init_repo()
        self.commit_text(".env", ENV_V1, "add env")
        self.commit_text(".env", ENV_V2, "rotate the database password")
        self.commit_text("web/.env", WEB_ENV, "add web env")
        # An annotated tag keeps pointing at the old commits unless the tool
        # rewrites tags (git filter-branch needs --tag-name-filter cat).
        _git(self.repo, "tag", "-a", "v1", "-m", "v1", "HEAD~1")
        self.scanner = Scanner(default_config())

    def commit_text(self, name, text, message):
        self.write_text(name, text)
        _git(self.repo, "add", "-f", name)
        _git(self.repo, "commit", "-q", "-m", message)

    def read_text(self, name):
        with open(os.path.join(self.repo, name), encoding="utf-8") as f:
            return f.read()

    def read_bytes(self, name):
        """Bytes of a file of the repository, None when it does not exist."""
        path = os.path.join(self.repo, name)
        if not os.path.lexists(path):
            return None
        with open(path, "rb") as f:
            return f.read()

    def write_text(self, name, text):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def status(self):
        """Every file of the work tree that is not committed as it is, the
        untracked and the ignored ones included."""
        return _git(
            self.repo, "status", "--porcelain=v1", "-z", "--ignored",
            "--untracked-files=all",
        ).stdout

    def scan_and_load(self, mode="full"):
        """Scan (both sources) like the Scan menu, then load the file like
        the Clean menu."""
        out = self.out_path(tui.output_path_for_mode("secrets", mode))
        tui.run_scan(self.scanner, self.repo, mode, "both", out, ScanOptions())
        return tui.load_scan_file(out)

    def clean_like_the_menu(self, loaded, tool, values=VALUES, files=(".env", "web/.env")):
        """Clean with the options the Clean menu passes once the user typed
        "yes" (tui.clean_options), then check: success; no value left in
        git log --all -p, in the history of the annotated tag v1 (still
        annotated), in the files, or for a new scan; no refs/original; the
        work tree lists the same files as before (no temp file left in the
        repository); the clean's temp directories were outside the
        repository and are gone."""
        before = self.status()
        made = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            made.append(path)
            return path

        with mock.patch.object(tempfile, "mkdtemp", side_effect=recording_mkdtemp):
            result = Cleaner().clean(
                self.repo, loaded.secrets, tui.clean_options(loaded, tool, dry_run=False)
            )
        self.assertTrue(result.success, result.message)
        self.assertEqual(len(loaded.secrets), result.secrets_removed)

        log = _git(self.repo, "log", "--all", "-p").stdout
        self.assertEqual(
            [], [v for v in values if v in log], "left in git log --all -p"
        )
        self.assertIn("***REMOVED***", log)
        self.assertEqual(
            "tag",
            _git(self.repo, "cat-file", "-t", "v1").stdout.strip(),
            "v1 is no longer an annotated tag",
        )
        tag_log = _git(self.repo, "log", "-p", "v1").stdout
        self.assertEqual(
            [], [v for v in values if v in tag_log], "left in the history of tag v1"
        )
        self.assertIn("***REMOVED***", tag_log)
        refs = _git(self.repo, "for-each-ref", "--format=%(refname)").stdout
        self.assertNotIn("refs/original/", refs)
        for name in files:
            text = self.read_text(name)
            self.assertEqual([], [v for v in values if v in text], "left in " + name)
        rescan = self.scanner.scan_both(self.repo, ScanOptions())
        self.assertEqual(0, rescan.secrets_found, "rescan: %r" % (rescan.secrets,))
        self.assertEqual(before, self.status(), "files left or changed in the work tree")

        repo = os.path.realpath(self.repo)
        self.assertTrue(
            made, "no temp directory: was the replacement file written in the repository?"
        )
        for path in made:
            self.assertNotEqual(repo, os.path.commonpath([repo, os.path.realpath(path)]), path)
            self.assertFalse(os.path.exists(path), path + " left behind")
        return result


@unittest.skipIf(not HAS_GIT, "git not available")
class FullFlowTest(_FlowRepoMixin, unittest.TestCase):
    """Full scan (the default of the Scan menu, both sources) -> JSON file
    -> analyze_json -> load_secrets_from_json -> clean."""

    def setUp(self):
        self.make_flow_repo()

    def scan(self):
        """Scan like the Scan menu; return the path of the file it wrote."""
        out = self.out_path("secrets.json")
        result = tui.run_scan(self.scanner, self.repo, "full", "both", out, ScanOptions())
        found = {(s.file, s.key, h.value) for s in result.secrets for h in s.history}
        self.assertEqual(FOUND, found)
        self.assertEqual(4, result.secrets_found)
        self.assertEqual(5, result.total_values)
        with open(out, encoding="utf-8") as f:
            self.assertEqual(result.to_dict(), json.load(f))
        return out

    def test_scan_result_json_is_analyzed_and_loaded(self):
        # The file the Go TUI writes, and now the Python one: the bare
        # ScanResult.to_dict() object. Before the fix: 0 entries, 0 secrets,
        # 0 values, and 0 secrets loaded.
        result = self.scanner.scan_both(self.repo, ScanOptions())
        out = self.out_path("secrets.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2)
        stats = Analyzer().analyze_json(out, AnalyzeOptions()).stats
        self.assertEqual(
            (5, 4, 5),
            (stats.total_entries, stats.unique_secrets, stats.unique_values),
        )
        self.assertEqual(VALUES, sorted(load_secrets_from_json(out).secrets))

    def test_full_scan_is_written_analyzed_and_loaded(self):
        out = self.scan()
        stats = Analyzer().analyze_json(out, AnalyzeOptions()).stats
        # Like the Go AnalyzeJSON: totalValues entries, secretsFound secrets.
        self.assertEqual(
            (5, 4, 5),
            (stats.total_entries, stats.unique_secrets, stats.unique_values),
        )
        loaded = tui.load_scan_file(out)
        self.assertEqual(5, len(loaded.secrets))
        self.assertEqual(VALUES, sorted(loaded.secrets))
        self.assertEqual([".env", "web/.env"], loaded.file_paths)
        self.assertEqual("both", loaded.source)

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_full_scan_cleans_history(self):
        self.clean_like_the_menu(tui.load_scan_file(self.scan()), "filter-repo")

    def test_full_scan_cleans_history_with_filter_branch(self):
        # Needs only git: it runs in CI even without git-filter-repo.
        self.clean_like_the_menu(tui.load_scan_file(self.scan()), "filter-branch")


@unittest.skipIf(not HAS_GIT, "git not available")
class StreamFlowTest(_FlowRepoMixin, unittest.TestCase):
    """Stream scan (both sources) -> JSONL file -> analyze_jsonl ->
    load_secrets_from_jsonl -> clean, on the lines the scanner writes."""

    def setUp(self):
        self.make_flow_repo()

    def scan(self):
        out = self.out_path("secrets.jsonl")
        self.assertIsNone(
            tui.run_scan(self.scanner, self.repo, "stream", "both", out, ScanOptions())
        )
        entries = _read_jsonl(out)
        self.assertEqual(FOUND, {(e["file"], e["key"], e["value"]) for e in entries})
        # 4 working-tree lines ("HEAD"), then the 5 history lines.
        self.assertEqual(9, len(entries), "entries: %r" % (entries,))
        return out

    def test_stream_scan_is_analyzed_and_loaded(self):
        out = self.scan()
        stats = Analyzer().analyze_jsonl(out, AnalyzeOptions()).stats
        self.assertEqual(
            (9, 4, 5),
            (stats.total_entries, stats.unique_secrets, stats.unique_values),
        )
        loaded = tui.load_scan_file(out)
        self.assertEqual(5, len(loaded.secrets))
        self.assertEqual(VALUES, sorted(loaded.secrets))
        self.assertEqual({".env", "web/.env"}, set(loaded.file_paths))

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_stream_scan_cleans_history(self):
        loaded = tui.load_scan_file(self.scan())
        # Before: "history", the working-tree lines were lost.
        self.assertEqual("both", loaded.source)
        self.clean_like_the_menu(loaded, "filter-repo")


@unittest.skipIf(not HAS_GIT, "git not available")
class ScanSourceTest(_FlowRepoMixin, unittest.TestCase):
    """The source the clean detects in the file the Scan menu writes is the
    part of the repository the scan read, as in Go."""

    CASES = (
        ("full", "history", "history"),
        ("full", "current", "current"),
        ("full", "both", "both"),
        ("stream", "history", "history"),
        ("stream", "current", "current"),
        ("stream", "both", "both"),
    )

    def setUp(self):
        self.make_flow_repo()

    def test_source_of_each_scan(self):
        for scan_mode, source, want in self.CASES:
            with self.subTest(mode=scan_mode, source=source):
                out = self.out_path(tui.output_path_for_mode("secrets", scan_mode))
                tui.run_scan(self.scanner, self.repo, scan_mode, source, out, ScanOptions())
                self.assertEqual(want, tui.load_scan_file(out).source)

    def test_stream_both_with_an_uncommitted_value(self):
        # scan_both_stream writes the working-tree lines (commit "HEAD"),
        # then the history lines, each pass deduplicated on its own:
        # WorkTree99!, only in the working tree, has a HEAD line, and
        # NewPass2024!, now only in history, a commit line.
        self.write_text(".env", ENV_V2.replace("NewPass2024!", "WorkTree99!"))
        out = self.out_path("secrets.jsonl")
        tui.run_scan(self.scanner, self.repo, "stream", "both", out, ScanOptions())
        loaded = tui.load_scan_file(out)
        self.assertIn("WorkTree99!", loaded.secrets)
        self.assertEqual("both", loaded.source)

    def test_stream_both_keeps_the_working_tree_lines(self):
        out = self.out_path("secrets.jsonl")
        tui.run_scan(self.scanner, self.repo, "stream", "both", out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertEqual(9, len(entries), entries)
        # The working tree first, like Go, then history.
        self.assertEqual(["HEAD"] * 4, [e["commit"] for e in entries[:4]])
        for e in entries[4:]:
            self.assertRegex(e["commit"], r"^[0-9a-f]{40}$")
        commits = {}
        for e in entries:
            commits.setdefault(e["value"], set()).add(e["commit"])
        for value in ("NewPass2024!", "abcd1234efgh", "tok_9f8e7d6c", "MailP4ss!"):
            with self.subTest(value=value):
                self.assertIn("HEAD", commits[value])
                hashes = commits[value] - {"HEAD"}
                self.assertEqual(1, len(hashes), commits[value])
                self.assertRegex(hashes.pop(), r"^[0-9a-f]{40}$")
        self.assertEqual(1, len(commits["OldPass2023!"]), commits["OldPass2023!"])
        self.assertRegex(next(iter(commits["OldPass2023!"])), r"^[0-9a-f]{40}$")
        self.assertEqual("both", load_secrets_from_jsonl(out).source)
        self.assertEqual(["secrets.jsonl"], os.listdir(os.path.dirname(out)))


@unittest.skipIf(not HAS_GIT, "git not available")
class StreamBothCurrentOnlyTest(_TempRepoMixin, unittest.TestCase):
    """A stream scan (both sources) of a repository whose only secret is in
    the working tree, never committed: its lines are all "HEAD" lines, and
    the loaded source is "current". This holds with the old scan_both_stream
    too (history had nothing to write); the case it broke, a value in both
    sources, is in ScanSourceTest and CommittedOnceStreamTest."""

    def setUp(self):
        self.init_repo()
        self.commit_readme()
        self.write_env()

    def test_the_source_is_current(self):
        out = self.out_path("secrets.jsonl")
        Scanner(default_config()).scan_both_stream(self.repo, out, ScanOptions())
        loaded = load_secrets_from_jsonl(out)
        self.assertEqual("current", loaded.source)
        self.assertIn("Sup3rS3cret!", loaded.secrets)


@unittest.skipIf(not HAS_GIT, "git not available")
class CommittedOnceStreamTest(_FlowRepoMixin, unittest.TestCase):
    """A stream scan (both sources) of a .env committed once and never
    changed: its value is in the working tree and in history. Each pass of
    scan_both_stream is deduplicated on its own, so the value has a "HEAD"
    line and a line with its commit, the file loads as "both", and the
    clean rewrites history. With one set over both passes only the HEAD
    line was written, the file loaded as "current", and the clean left
    every commit as it was."""

    def setUp(self):
        self.init_repo()
        self.commit_env()  # DB_PASSWORD=Sup3rS3cret!, the only commit
        _git(self.repo, "tag", "-a", "v1", "-m", "v1")
        self.scanner = Scanner(default_config())

    def scan_and_load_stream(self):
        out = self.out_path("secrets.jsonl")
        tui.run_scan(self.scanner, self.repo, "stream", "both", out, ScanOptions())
        commits = [e["commit"] for e in _read_jsonl(out) if e["value"] == "Sup3rS3cret!"]
        self.assertEqual(2, len(commits), commits)
        self.assertEqual("HEAD", commits[0])
        self.assertRegex(commits[1], r"^[0-9a-f]{40}$")
        loaded = tui.load_scan_file(out)
        self.assertEqual("both", loaded.source)
        self.assertEqual(["Sup3rS3cret!"], loaded.secrets)
        self.assertEqual([".env"], loaded.file_paths)
        return loaded

    def test_the_file_loads_as_both(self):
        self.scan_and_load_stream()

    def test_the_clean_rewrites_history_with_filter_branch(self):
        self.clean_like_the_menu(
            self.scan_and_load_stream(), "filter-branch",
            values=["Sup3rS3cret!"], files=(".env",),
        )

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_the_clean_rewrites_history_with_filter_repo(self):
        self.clean_like_the_menu(
            self.scan_and_load_stream(), "filter-repo",
            values=["Sup3rS3cret!"], files=(".env",),
        )


@unittest.skipIf(not HAS_GIT, "git not available")
class UncommittedCleanTest(_FlowRepoMixin, unittest.TestCase):
    """A listed file with uncommitted changes is cleaned without losing them:
    a new password and a LOG_LEVEL line were in the work tree, and the clean
    must keep the second. An untracked file is left alone. The repository is
    not a fresh clone."""

    def setUp(self):
        self.make_flow_repo()
        self.write_text(".env", LOCAL_ENV)  # not committed
        self.write_text("notes.txt", "hello\n")  # untracked
        status = self.status()
        # Not "??": a global ignore file (still read with GIT_CONFIG_GLOBAL
        # set to /dev/null) could make it "!!". The before/after comparison
        # of clean_like_the_menu holds either way.
        self.assertIn(" M .env", status)
        self.assertIn("notes.txt", status)

    def check(self, tool):
        loaded = self.scan_and_load("full")
        self.assertEqual("both", loaded.source)
        self.assertIn("WorkTree99!", loaded.secrets)
        # Its before/after status check proves .env is still modified and
        # notes.txt is still there.
        self.clean_like_the_menu(loaded, tool, values=VALUES + ["WorkTree99!"])
        self.assertEqual(CLEANED_LOCAL_ENV, self.read_text(".env"))
        self.assertEqual("hello\n", self.read_text("notes.txt"))

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_with_filter_repo(self):
        self.check("filter-repo")

    def test_with_filter_branch(self):
        self.check("filter-branch")


@unittest.skipIf(not HAS_GIT, "git not available")
class ScanMenuTest(_FlowRepoMixin, unittest.TestCase):
    """The Scan menu, with its default answers (Full mode, both sources),
    writes the output file it names: it printed "Output file: ..." and
    wrote nothing."""

    def setUp(self):
        self.make_flow_repo()

    def test_default_answers_write_the_full_scan_file(self):
        out = self.out_path("secrets.json")
        # repository, mode, source, branch, output file, config, Enter
        printed = _run_menu(tui._scan_workflow, [self.repo, "", "", "", out, "", ""])
        self.assertTrue(os.path.isfile(out), "no %s; menu output:\n%s" % (out, printed))
        with open(out, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(4, data["secretsFound"])
        self.assertEqual(5, data["totalValues"])
        self.assertIn(out, printed)


class CleanOptionsTest(unittest.TestCase):
    """tui.clean_options: the options the Clean menu passes, no git."""

    def setUp(self):
        self.loaded = LoadSecretsResult(
            secrets=["Secret1Value"],
            file_paths=[".env", "web/.env"],
            file_map={".env": 1, "web/.env": 1},
            source="both",
        )

    def test_a_confirmed_clean_is_forced(self):
        o = tui.clean_options(self.loaded, "filter-repo", dry_run=False)
        self.assertEqual(
            ("filter-repo", "both", {".env": True, "web/.env": True}, False, True, False),
            (o.tool, o.source, o.file_paths, o.dry_run, o.force, o.no_backup),
        )

    def test_a_dry_run_is_not_forced(self):
        o = tui.clean_options(self.loaded, "filter-repo", dry_run=True)
        self.assertTrue(o.dry_run)
        self.assertFalse(o.force)


@unittest.skipIf(not HAS_GIT, "git not available")
class CleanMenuFlowTest(_FlowRepoMixin, unittest.TestCase):
    """The real Clean menu on the flow repository, scan file written by the
    Scan step: the answers are those of a user who confirms."""

    def setUp(self):
        self.make_flow_repo()
        self.scan_file = self.out_path("secrets.json")
        tui.run_scan(self.scanner, self.repo, "full", "both", self.scan_file, ScanOptions())

    def history_values_left(self):
        log = _git(self.repo, "log", "--all", "-p").stdout
        return [v for v in VALUES if v in log]

    def test_a_confirmed_clean_with_filter_branch_rewrites_history(self):
        # The last entry of the tool menu is git-filter-branch: after "Auto",
        # and the tools that are installed.
        tools = tui.get_available_tools()
        choice = str(2 + bool(tools["filter-repo"]) + bool(tools["bfg"]))
        # scan file, repository, tool, dry run, confirmation, Enter
        printed = _run_menu(
            tui._clean_workflow, [self.scan_file, self.repo, choice, "n", "yes", ""]
        )
        self.assertIn("Clean Complete", printed, printed)
        # The result line, not the menu: the tool menu always lists
        # filter-branch, and filter-repo when it is installed.
        self.assertIn("Tool used:         filter-branch", printed)
        # The backup branch is rewritten with the other refs: no restore point.
        self.assertIn("Backup branch:     backup-before-clean-", printed)
        self.assertIn("Not a restore point", printed)
        # The old menu printed "Force push" only in its "Next Steps", after
        # the clean ran: the confirmation itself must warn about it.
        confirmation = printed.split("Starting clean operation")[0].lower()
        self.assertIn("force push", confirmation)
        self.assertIn("commit the others first", confirmation)
        self.assertNotIn("or stash", confirmation)
        self.assertEqual([], self.history_values_left())

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_a_confirmed_clean_with_auto_rewrites_history(self):
        printed = _run_menu(
            tui._clean_workflow, [self.scan_file, self.repo, "", "n", "yes", ""]
        )
        self.assertIn("Clean Complete", printed, printed)
        # "Auto" picks filter-repo when it is installed (this test needs it).
        self.assertIn("Tool used:         filter-repo", printed)
        self.assertEqual([], self.history_values_left())

    def test_ctrl_c_during_the_rewrite_says_history_may_have_been_rewritten(self):
        # clean() returns no result when it is interrupted: the menu tells
        # what to check.
        with mock.patch.object(Cleaner, "clean", side_effect=KeyboardInterrupt):
            printed = _run_menu(
                tui._clean_workflow, [self.scan_file, self.repo, "", "n", "yes", ""]
            )
        self.assertIn("Clean cancelled", printed)
        self.assertIn("History may already have been rewritten", printed)
        self.assertIn("git log --all", printed)
        self.assertIn("backup-before-clean-", printed)

    def test_ctrl_c_during_a_dry_run_says_nothing_was_rewritten(self):
        with mock.patch.object(Cleaner, "clean", side_effect=KeyboardInterrupt):
            printed = _run_menu(tui._clean_workflow, [self.scan_file, self.repo, "", "", ""])
        self.assertIn("Clean cancelled", printed)
        self.assertNotIn("rewritten", printed)

    def test_a_dry_run_changes_nothing(self):
        refs = _git(self.repo, "for-each-ref").stdout
        status = self.status()
        # scan file, repository, tool, dry run (default: yes), Enter
        printed = _run_menu(tui._clean_workflow, [self.scan_file, self.repo, "", "", ""])
        self.assertIn("Dry run", printed)
        self.assertIn("Clean Complete", printed)
        self.assertEqual(refs, _git(self.repo, "for-each-ref").stdout)
        self.assertEqual(status, self.status())
        self.assertEqual(sorted(VALUES), sorted(self.history_values_left()))


class CleanMenuTest(_TempFileMixin, unittest.TestCase):
    """The Clean menu stops on a scan file it does not understand: it loaded
    0 secrets from it and printed "Clean Complete!"."""

    def test_a_file_not_understood_is_reported(self):
        scan_file = self.write_temp(
            "secrets.json",
            json.dumps({"version": 2, "findings": [{"file": ".env", "value": "Secret1Value"}]}),
        )
        # scan file, repository, tool, dry run, Enter: enough answers for
        # the old menu to reach its "Clean Complete!".
        printed = _run_menu(
            tui._clean_workflow, [scan_file, os.path.dirname(scan_file), "", "", ""]
        )
        self.assertIn("not understood", printed)
        self.assertNotIn("Clean Complete", printed)


class ScanOutputTest(_TempFileMixin, unittest.TestCase):
    """The Scan menu writes a full scan like the Go saveResultToFile, to a
    path whose extension follows the mode."""

    def test_output_path_for_mode(self):
        cases = (
            ("secrets.json", "full", "secrets.json"),
            ("secrets.jsonl", "full", "secrets.json"),
            ("out", "full", "out.json"),
            ("out.jsonl", "fast", "out.json"),
            ("secrets.json", "stream", "secrets.jsonl"),
            ("secrets.jsonl", "stream", "secrets.jsonl"),
            ("out", "stream", "out.jsonl"),
        )
        for path, mode, want in cases:
            with self.subTest(path=path, mode=mode):
                self.assertEqual(want, tui.output_path_for_mode(path, mode))

    def test_save_scan_result_writes_to_dict_like_go(self):
        value = SecretValue(
            value="P\u00e4ssw\u00f6rt99",
            masked_value="P\u00e4******99",
            commits=["0123abcd"],
            authors=["Zo\u00e9"],
            first_seen="2026-01-01T10:00:00+01:00",
            last_seen="2026-01-01T10:00:00+01:00",
        )
        result = ScanResult(
            repository="/repo",
            branch="--all",
            secrets_found=1,
            total_values=1,
            secrets=[
                Secret(
                    file="\u00e9.env",
                    key="DB_PASSWORD",
                    type="password",
                    change_count=1,
                    total_occurrences=1,
                    authors=["Zo\u00e9"],
                    history=[value],
                )
            ],
            scan_date="2026-01-01T10:00:00",
        )
        path = self.temp_path("secrets.json")
        tui.save_scan_result(result, path)
        with open(path, "rb") as f:
            text = f.read().decode("ascii")  # ensure_ascii escapes the rest
        self.assertTrue(
            text.startswith('{\n  "repository": "/repo",\n  "branch": "--all",\n'), text
        )
        self.assertEqual(result.to_dict(), json.loads(text))

    def test_save_scan_result_raises_when_it_cannot_write(self):
        result = ScanResult(repository=".", branch="--all", secrets_found=0, total_values=0)
        path = os.path.join(self.temp_path("missing-dir"), "secrets.json")
        with self.assertRaises(OSError):
            tui.save_scan_result(result, path)


class AnalyzeJsonTest(_TempFileMixin, unittest.TestCase):
    """analyze_json reads the scan's own JSON like the Go AnalyzeJSON: it
    expected {"results": [...]} and gave 0 entries and 0 secrets."""

    def analyze(self, text):
        return Analyzer().analyze_json(self.write_temp("scan.json", text), AnalyzeOptions())

    def test_reads_the_scan_format(self):
        analysis = self.analyze(json.dumps(GO_SCAN))
        stats = analysis.stats
        self.assertEqual(
            (3, 2, 3), (stats.total_entries, stats.unique_secrets, stats.unique_values)
        )
        self.assertEqual(
            [(".env", 1), ("web/.env", 1)], [(s.file, s.count) for s in stats.top_files]
        )
        self.assertEqual(
            [("Alice", 2), ("current", 1)], [(a.author, a.count) for a in stats.top_authors]
        )
        self.assertEqual([("password", 2)], [(t.type, t.count) for t in stats.type_breakdown])
        first = analysis.secrets[0]
        self.assertEqual(
            ("DB_PASSWORD", 2, 3), (first.key, first.change_count, first.total_occurrences)
        )
        self.assertEqual([2, 1], [v.occurrences for v in first.history])
        self.assertEqual("2026-01-01T10:00:00+01:00", first.first_seen)
        self.assertEqual("2026-03-01T10:00:00Z", first.last_seen)

    def test_keeps_reading_the_results_format(self):
        entries = [
            {"file": ".env", "key": "DB_PASSWORD", "value": "OldPass2023!",
             "type": "password", "author": "Alice", "date": "2026-01-01T10:00:00Z"},
            {"file": ".env", "key": "DB_PASSWORD", "value": "NewPass2024!",
             "type": "password", "author": "Bob", "date": "2026-02-01T10:00:00Z"},
        ]
        for doc in ({"results": entries}, entries):
            with self.subTest(kind=type(doc).__name__):
                stats = self.analyze(json.dumps(doc)).stats
                self.assertEqual(
                    (2, 1, 2),
                    (stats.total_entries, stats.unique_secrets, stats.unique_values),
                )

    def test_rejects_a_file_that_is_not_a_scan_result(self):
        for text in ('{"foo": 1}', '"secrets"', "", "   ", "{not json"):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "not understood"):
                    self.analyze(text)


class LoadSecretsFromJsonTest(_TempFileMixin, unittest.TestCase):
    """load_secrets_from_json reads the scan's own JSON and detects the
    source like the Go LoadSecretsFromJSON: it loaded 0 secrets from it, and
    the clean then reported "No secrets to clean" as a success."""

    def load(self, doc):
        text = doc if isinstance(doc, str) else json.dumps(doc)
        return load_secrets_from_json(self.write_temp("scan.json", text))

    def test_reads_the_scan_format(self):
        loaded = self.load(GO_SCAN)
        self.assertEqual(["NewPass2024!", "OldPass2023!", "MailP4ss!"], loaded.secrets)
        self.assertEqual([".env", "web/.env"], loaded.file_paths)
        self.assertEqual("both", loaded.source)

    def test_source_like_go(self):
        cases = (
            ("Go history scan", _scan_doc("--all", ["0123abcd"]), "history"),
            ("Go current scan", _scan_doc("HEAD (current files)", ["current"]), "current"),
            ("Go commits of both kinds", _scan_doc("main", ["0123abcd"], ["current"]), "both"),
            ("Python scan_current, no commit", _scan_doc("HEAD", []), "current"),
            ("scan_both branch", _scan_doc("--all + current files", ["0123abcd"]), "both"),
            ("Python history scan", _scan_doc("--all", ["0123abcd"], ["4567ef01"]), "history"),
        )
        for name, doc, want in cases:
            with self.subTest(name):
                self.assertEqual(want, self.load(doc).source)

    def test_skips_empty_and_removed_values(self):
        doc = _scan_doc("--all", ["0123abcd"], ["0123abcd"], ["0123abcd"])
        history = doc["secrets"][0]["history"]
        history[0]["value"] = ""
        history[1]["value"] = "***REMOVED***"
        self.assertEqual([history[2]["value"]], self.load(doc).secrets)

    def test_keeps_reading_the_results_format(self):
        entries = [
            {"file": ".env", "key": "DB_PASSWORD", "value": "OldPass2023!", "commit": "0123abcd"},
            {"file": "web/.env", "key": "SMTP_PASSWORD", "value": "MailP4ss!", "commit": "current"},
        ]
        for doc in ({"results": entries}, entries):
            with self.subTest(kind=type(doc).__name__):
                loaded = self.load(doc)
                self.assertEqual(["OldPass2023!", "MailP4ss!"], loaded.secrets)
                self.assertEqual([".env", "web/.env"], loaded.file_paths)
                self.assertEqual("both", loaded.source)

    def test_a_scan_that_found_nothing_is_not_an_error(self):
        for doc in ({"branch": "--all", "secrets": []}, {"results": []}):
            with self.subTest(doc=doc):
                self.assertEqual([], self.load(doc).secrets)

    def test_a_file_not_understood_raises(self):
        texts = (
            "",
            "  \n",
            "{not json",
            '{"foo": 1}',
            '"secrets"',
            '{"secrets": [{"file": ".env", "key": "K"}]}',
            '{"results": [{"file": ".env"}]}',
        )
        for text in texts:
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "not understood"):
                    self.load(text)


class LoadSecretsFromJsonlTest(_TempFileMixin, unittest.TestCase):
    """load_secrets_from_jsonl detects the source like the Go
    LoadSecretsFromJSONL, and knows the "HEAD" commit of the Python
    scan_current_stream lines: it took them for history, so the clean of a
    current-only stream scan rewrote history and left the files."""

    def load(self, *items):
        lines = [item if isinstance(item, str) else json.dumps(item) for item in items]
        text = "".join(line + "\n" for line in lines)
        return load_secrets_from_jsonl(self.write_temp("scan.jsonl", text))

    @staticmethod
    def entry(value, **fields):
        item = {"file": ".env", "key": "DB_PASSWORD", "value": value}
        item.update(fields)
        return item

    def test_source_like_go(self):
        cases = (
            ("history commit", [self.entry("Secret1Value", commit="0123abcd")], "history"),
            ("Go working tree", [self.entry("Secret1Value", commit="current")], "current"),
            ("Python working tree", [self.entry("Secret1Value", commit="HEAD")], "current"),
            (
                "both",
                [
                    self.entry("Secret1Value", commit="0123abcd"),
                    self.entry("Secret2Value", commit="HEAD"),
                ],
                "both",
            ),
            ("no commit", [self.entry("Secret1Value")], "both"),
        )
        for name, items, want in cases:
            with self.subTest(name):
                self.assertEqual(want, self.load(*items).source)

    def test_skips_empty_and_removed_values(self):
        loaded = self.load(
            self.entry("", file="a.env", commit="current"),
            self.entry("***REMOVED***", file="b.env", commit="current"),
            self.entry("Secret1Value", file="c.env", commit="0123abcd"),
        )
        self.assertEqual(["Secret1Value"], loaded.secrets)
        self.assertEqual(["c.env"], loaded.file_paths)
        self.assertEqual("history", loaded.source)

    def test_longest_secret_first(self):
        loaded = self.load(
            self.entry("abc12", commit="0123abcd"),
            self.entry("abc1234567", commit="0123abcd"),
        )
        self.assertEqual(["abc1234567", "abc12"], loaded.secrets)

    def test_an_empty_file_is_an_empty_scan(self):
        loaded = load_secrets_from_jsonl(self.write_temp("scan.jsonl", ""))
        self.assertEqual([], loaded.secrets)

    def test_a_line_that_is_not_json_raises(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            self.load(self.entry("Secret1Value", commit="0123abcd"), "{not json")

    def test_a_file_not_understood_raises(self):
        with self.assertRaisesRegex(ValueError, "not understood"):
            self.load({"foo": 1}, "[1, 2]")


if __name__ == "__main__":
    unittest.main()
