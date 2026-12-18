"""End-to-end tests of the Python flow: Scan menu -> output file -> Analyze
-> Clean, on the repository of the v1.1.0 check: an upper-case .env
committed, then its password rotated, then a web/.env.

Before this fix the Full scan wrote no file, analyze_json and
load_secrets_from_json expected {"results": [...]} and read nothing from a
real scan, and the clean then reported "No secrets to clean" as a success.
git runs with GIT_CONFIG_GLOBAL=/dev/null (_isolate_git_env, via
init_repo): git-filter-repo crashes on some global configurations, and it
inherits os.environ from the cleaner.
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
    CleanOptions,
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

HAS_GIT = shutil.which("git") is not None
# Not has_filter_repo(): it ignores the exit code of "git filter-repo
# --version" and answers True wherever git is installed.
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
    .env committed, then its password rotated, then a web/.env."""

    def make_flow_repo(self):
        self.init_repo()
        self.commit_text(".env", ENV_V1, "add env")
        self.commit_text(".env", ENV_V2, "rotate the database password")
        self.commit_text("web/.env", WEB_ENV, "add web env")
        self.scanner = Scanner(default_config())

    def commit_text(self, name, text, message):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        _git(self.repo, "add", "-f", name)
        _git(self.repo, "commit", "-q", "-m", message)

    def clean_with_filter_repo(self, loaded):
        """Clean with Cleaner.clean and git-filter-repo, like the Clean menu
        but with force=True (see below), then check that no value is left in
        history, in the files, or for a new scan."""
        # force: filter-repo refuses to rewrite a repository that is not a
        # fresh clone, and the test repository is not one.
        result = Cleaner().clean(
            self.repo,
            loaded.secrets,
            CleanOptions(
                tool="filter-repo",
                source=loaded.source,
                file_paths={fp: True for fp in loaded.file_paths},
                force=True,
            ),
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual(5, result.secrets_removed)

        log = _git(self.repo, "log", "--all", "-p").stdout
        self.assertEqual(
            [], [v for v in VALUES if v in log], "left in git log --all -p"
        )
        self.assertIn("***REMOVED***", log)
        for name in (".env", "web/.env"):
            with open(os.path.join(self.repo, name), encoding="utf-8") as f:
                text = f.read()
            self.assertEqual([], [v for v in VALUES if v in text], "left in " + name)
        rescan = self.scanner.scan_both(self.repo, ScanOptions())
        self.assertEqual(0, rescan.secrets_found, "rescan: %r" % (rescan.secrets,))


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
        self.clean_with_filter_repo(tui.load_scan_file(self.scan()))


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
        self.assertEqual(5, len(entries), "entries: %r" % (entries,))
        return out

    def test_stream_scan_is_analyzed_and_loaded(self):
        out = self.scan()
        stats = Analyzer().analyze_jsonl(out, AnalyzeOptions()).stats
        self.assertEqual(
            (5, 4, 5),
            (stats.total_entries, stats.unique_secrets, stats.unique_values),
        )
        loaded = tui.load_scan_file(out)
        self.assertEqual(5, len(loaded.secrets))
        self.assertEqual(VALUES, sorted(loaded.secrets))
        self.assertEqual({".env", "web/.env"}, set(loaded.file_paths))

    @unittest.skipIf(not HAS_FILTER_REPO, "git-filter-repo not installed")
    def test_stream_scan_cleans_history(self):
        self.clean_with_filter_repo(tui.load_scan_file(self.scan()))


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
        # scan_both_stream writes the history lines first and skips a
        # working-tree value already written: only a value that is not in
        # history gets a working-tree ("HEAD") line.
        with open(os.path.join(self.repo, ".env"), "w", encoding="utf-8") as f:
            f.write(ENV_V2.replace("NewPass2024!", "WorkTree99!"))
        out = self.out_path("secrets.jsonl")
        tui.run_scan(self.scanner, self.repo, "stream", "both", out, ScanOptions())
        loaded = tui.load_scan_file(out)
        self.assertIn("WorkTree99!", loaded.secrets)
        self.assertEqual("both", loaded.source)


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
