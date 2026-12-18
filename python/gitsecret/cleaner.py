import dataclasses
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Dict, List, Optional


@dataclasses.dataclass
class CleanOptions:
    """Options for cleaning secrets from git history."""
    tool: str = "auto"
    source: str = "both"
    file_paths: Optional[Dict[str, bool]] = None
    dry_run: bool = False
    force: bool = False
    no_backup: bool = False
    on_progress: Optional[Callable[[str], None]] = None


@dataclasses.dataclass
class CleanResult:
    """Result of a cleaning operation."""
    tool: str = ""
    source: str = ""
    secrets_removed: int = 0
    patterns_used: int = 0
    files_modified: int = 0
    success: bool = False
    message: str = ""
    backup_branch: str = ""
    dry_run: bool = False
    preview_secrets: Optional[List[str]] = None


@dataclasses.dataclass
class LoadSecretsResult:
    """Result of loading secrets from a file."""
    secrets: List[str]
    file_paths: List[str]
    file_map: Dict[str, int]
    source: str


def has_filter_repo() -> bool:
    """Check if git-filter-repo is available."""
    try:
        subprocess.run(
            ["git", "filter-repo", "--version"],
            capture_output=True,
            timeout=5
        )
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def has_bfg() -> bool:
    """Check if BFG is available."""
    try:
        subprocess.run(
            ["bfg", "--version"],
            capture_output=True,
            timeout=5
        )
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        pass

    try:
        subprocess.run(
            ["java", "-jar", "bfg.jar", "--version"],
            capture_output=True,
            timeout=5
        )
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def get_available_tools() -> Dict[str, bool]:
    """Get dict of available tools."""
    return {
        "filter-repo": has_filter_repo(),
        "bfg": has_bfg(),
        "filter-branch": True,
    }


def mask_secret(value: str) -> str:
    """Mask a secret value: show first 2 and last 2 chars, replace middle with asterisks."""
    if len(value) <= 4:
        return "****"
    mask_len = min(len(value) - 4, 16)
    return value[:2] + ("*" * mask_len) + value[-2:]


# Commit of a value found in the working tree: "current" in the Go output
# (in the commits of a full scan and the commit of a stream line), "HEAD" in
# a Python scan_current_stream line. History commits are hashes.
_WORKING_TREE_COMMITS = frozenset({"current", "HEAD"})

# End of the branch of a scan that read history and the working tree: the Go
# ScanBoth and the Python scan_both both write "<branch> + current files".
_BOTH_SOURCES_BRANCH_SUFFIX = " + current files"


def _is_cleanable(value) -> bool:
    """Like the Go loaders: an empty value, or one that already holds
    REMOVED (***REMOVED***), is not a secret to clean."""
    return isinstance(value, str) and value != "" and "REMOVED" not in value


def _commit_source(commit) -> str:
    """Source of one commit: "current" for a working-tree marker, "history"
    for any other non-empty commit, "" when there is no commit."""
    if not isinstance(commit, str) or not commit:
        return ""
    return "current" if commit in _WORKING_TREE_COMMITS else "history"


def _source_of(sources) -> str:
    """The Go rule, over the set of sources seen: "current" when only
    working-tree values were seen, "history" when only history values were,
    otherwise "both" (also when none was: the clean then covers both)."""
    if sources == {"current"}:
        return "current"
    if sources == {"history"}:
        return "history"
    return "both"


def _longest_first(values) -> List[str]:
    """The distinct values, longest first, then in alphabetical order: a
    secret that contains a shorter one is replaced before it, in the regex
    alternation given to filter-repo and in _clean_current_files."""
    return sorted(set(values), key=lambda v: (-len(v), v))


def _add_file(file_paths: List[str], file_map: Dict[str, int], fp) -> None:
    """Record fp, a non-empty string, once in file_paths and count it."""
    if not isinstance(fp, str) or not fp:
        return
    if fp not in file_map:
        file_paths.append(fp)
    file_map[fp] = file_map.get(fp, 0) + 1


class Cleaner:
    """Cleans secrets from git repositories."""

    def clean(
        self,
        repo_path: str,
        secrets: List[str],
        opts: CleanOptions,
    ) -> CleanResult:
        """Clean secrets from git history and/or current files."""
        result = CleanResult()

        if not secrets:
            result.success = True
            result.message = "No secrets to clean"
            return result

        if not opts.source:
            opts.source = "both"

        result.source = opts.source
        result.dry_run = opts.dry_run

        if opts.tool == "auto":
            tool = self._select_best_tool()
        else:
            tool = opts.tool

        result.tool = tool

        patterns = self._group_secrets_into_patterns(secrets)
        result.patterns_used = len(patterns)

        if opts.dry_run:
            preview = [mask_secret(s) for s in secrets[:10]]
            result.preview_secrets = preview
            result.success = True
            result.message = f"Dry run: would remove {len(secrets)} secrets using {tool}"
            return result

        if not opts.no_backup:
            pid = os.getpid()
            backup_name = f"backup-before-clean-{pid}"
            try:
                subprocess.run(
                    ["git", "branch", backup_name],
                    cwd=repo_path,
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                result.backup_branch = backup_name
            except subprocess.SubprocessError as e:
                result.success = False
                result.message = f"Failed to create backup branch: {e}"
                return result

        if opts.source in ("current", "both"):
            allowed_files = opts.file_paths if opts.file_paths else {}
            modified = self._clean_current_files(repo_path, secrets, allowed_files)
            result.files_modified = modified

        if opts.source in ("history", "both"):
            try:
                if tool == "filter-repo":
                    self._clean_with_filter_repo(repo_path, patterns, opts)
                elif tool == "bfg":
                    self._clean_with_bfg(repo_path, secrets, opts)
                else:
                    self._clean_with_filter_branch(repo_path, patterns, opts)
            except subprocess.SubprocessError as e:
                result.success = False
                result.message = f"Failed to clean history with {tool}: {e}"
                return result

        try:
            subprocess.run(
                ["git", "reflog", "expire", "--expire=now", "--all"],
                cwd=repo_path,
                capture_output=True,
                timeout=60,
            )
            subprocess.run(
                ["git", "gc", "--prune=now", "--aggressive"],
                cwd=repo_path,
                capture_output=True,
                timeout=120,
            )
        except subprocess.SubprocessError as e:
            result.success = False
            result.message = f"Failed to clean up git: {e}"
            return result

        result.success = True
        result.secrets_removed = len(secrets)
        result.message = f"Successfully cleaned {len(secrets)} secrets from {opts.source}"

        return result

    def _clean_current_files(
        self,
        repo_path: str,
        secrets: List[str],
        allowed_files: Dict[str, bool],
    ) -> int:
        """Clean secrets from current files."""
        modified_count = 0

        if not allowed_files:
            try:
                result = subprocess.run(
                    ["git", "ls-files"],
                    cwd=repo_path,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                tracked_files = result.stdout.strip().split("\n")
                allowed_files = {f: True for f in tracked_files if f}
            except subprocess.SubprocessError:
                return 0

        for file_path in allowed_files:
            full_path = os.path.join(repo_path, file_path)

            if not os.path.isfile(full_path):
                continue

            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                original_content = content

                for secret in secrets:
                    content = content.replace(secret, "***REMOVED***")

                if content != original_content:
                    with open(full_path, "w", encoding="utf-8") as f:
                        f.write(content)
                    modified_count += 1
            except (OSError, IOError):
                continue

        return modified_count

    def _clean_with_filter_repo(
        self,
        repo_path: str,
        patterns: List[str],
        opts: CleanOptions,
    ) -> None:
        """Clean using git-filter-repo."""
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False,
            dir=repo_path,
        ) as f:
            for pattern in patterns:
                f.write(f"regex:{pattern}==>***REMOVED***\n")
            temp_file = f.name

        try:
            cmd = ["git", "filter-repo", "--replace-text", temp_file]
            if opts.force:
                cmd.append("--force")

            subprocess.run(
                cmd,
                cwd=repo_path,
                check=True,
                timeout=600,
            )
        finally:
            try:
                os.unlink(temp_file)
            except OSError:
                pass

    def _clean_with_bfg(
        self,
        repo_path: str,
        secrets: List[str],
        opts: CleanOptions,
    ) -> None:
        """Clean using BFG."""
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False,
            dir=repo_path,
        ) as f:
            for secret in secrets:
                f.write(secret + "\n")
            temp_file = f.name

        try:
            cmd = ["bfg", "--replace-text", temp_file, repo_path]

            subprocess.run(
                cmd,
                cwd=repo_path,
                check=True,
                timeout=600,
            )
        except FileNotFoundError:
            cmd = ["java", "-jar", "bfg.jar", "--replace-text", temp_file, repo_path]
            subprocess.run(
                cmd,
                cwd=repo_path,
                check=True,
                timeout=600,
            )
        finally:
            try:
                os.unlink(temp_file)
            except OSError:
                pass

    def _clean_with_filter_branch(
        self,
        repo_path: str,
        patterns: List[str],
        opts: CleanOptions,
    ) -> None:
        """Clean using git-filter-branch."""
        sed_exprs = []
        for pattern in patterns:
            escaped_pattern = pattern.replace("~", "\\~")
            sed_exprs.append(f"s~{escaped_pattern}~***REMOVED***~g")

        sed_script = ";".join(sed_exprs)

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".sed",
            delete=False,
            dir=repo_path,
        ) as f:
            f.write(sed_script)
            sed_file = f.name

        try:
            tree_filter = f"find . -type f ! -path './.git*' -exec sed -i -f {sed_file} {{}} + 2>/dev/null || true"

            cmd = [
                "git",
                "filter-branch",
                "-f",
                "--tree-filter",
                tree_filter,
                "--",
                "--all",
            ]

            subprocess.run(
                cmd,
                cwd=repo_path,
                check=True,
                timeout=600,
            )
        finally:
            try:
                os.unlink(sed_file)
            except OSError:
                pass

    @staticmethod
    def load_secrets_from_jsonl(path: str) -> LoadSecretsResult:
        """Load secrets from a stream scan (JSONL) file and detect the source.

        Like the Go LoadSecretsFromJSONL, only the lines whose value is
        cleanable (_is_cleanable) give a secret, a file and a source; the
        commit of a line gives its source (_commit_source): "current" (Go)
        or "HEAD" (Python scan_current_stream) for the working tree, a hash
        for history. Unlike Go, a line that is not JSON raises instead of
        being skipped: the clean must not run on part of a damaged file.

        Raises ValueError when a line is not JSON, or when the file has
        lines but none is a scan entry (a JSON object with a "value"): the
        file was not understood. An empty file is a scan that found nothing.
        """
        values: List[str] = []
        file_paths: List[str] = []
        file_map: Dict[str, int] = {}
        sources = set()
        lines = 0
        entries = 0

        with open(path, "r", encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as e:
                    raise ValueError(
                        f"{path} was not understood: line {number} is not JSON ({e})"
                    ) from e
                if not isinstance(item, dict) or "value" not in item:
                    continue
                entries += 1
                if not _is_cleanable(item["value"]):
                    continue
                values.append(item["value"])
                _add_file(file_paths, file_map, item.get("file"))
                source = _commit_source(item.get("commit"))
                if source:
                    sources.add(source)

        if lines and not entries:
            raise ValueError(
                f"{path} was not understood: none of its {lines} lines is a "
                'scan entry (a JSON object with a "value")'
            )

        return LoadSecretsResult(
            secrets=_longest_first(values),
            file_paths=file_paths,
            file_map=file_map,
            source=_source_of(sources),
        )

    @staticmethod
    def load_secrets_from_json(path: str) -> LoadSecretsResult:
        """Load secrets from a full scan (JSON) file and detect the source.

        The scan writes ScanResult.to_dict(), the format of the Go
        saveResultToFile: {"branch": ..., "secrets": [{"file", "key",
        "history": [{"value", "commits", ...}]}]}. It is read like the Go
        LoadSecretsFromJSON: the secrets are the cleanable values
        (_is_cleanable) of every history entry, the files those of every
        secret, and each commit gives a source (_commit_source). Two more
        signs of the working tree, for the Python output: a value with no
        commit (Python scan_current records none), and a branch ending with
        " + current files" (Python scan_both keeps only the history commits
        of a value that is also in the working tree).

        The flat format {"results": [{"file", "value", "commit"}]}, or a
        bare list of such entries, is still read, each entry like a JSONL
        line; no writer of this project produced it.

        Raises ValueError when the file is empty, is not JSON, is in neither
        format, or lists entries none of which holds a "value": the file was
        not understood, and the clean must say so instead of reporting that
        there is nothing to clean.
        """
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        if not text.strip():
            raise ValueError(f"{path} was not understood: it is empty")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"{path} was not understood: it is not JSON ({e})") from e

        values: List[str] = []
        file_paths: List[str] = []
        file_map: Dict[str, int] = {}
        sources = set()
        listed = 0  # secrets (scan format) or entries (flat format)
        entries = 0  # value entries among them
        kind = "entries"

        if isinstance(data, dict) and isinstance(data.get("secrets"), list):
            kind = "secrets"
            branch = data.get("branch")
            if isinstance(branch, str) and branch.endswith(_BOTH_SOURCES_BRANCH_SUFFIX):
                sources.add("current")
            for secret in data["secrets"]:
                listed += 1
                if not isinstance(secret, dict):
                    continue
                _add_file(file_paths, file_map, secret.get("file"))
                history = secret.get("history")
                for value_entry in history if isinstance(history, list) else []:
                    if not isinstance(value_entry, dict) or "value" not in value_entry:
                        continue
                    entries += 1
                    if _is_cleanable(value_entry["value"]):
                        values.append(value_entry["value"])
                    commits = value_entry.get("commits")
                    if not isinstance(commits, list) or not commits:
                        sources.add("current")
                        continue
                    for commit in commits:
                        source = _commit_source(commit)
                        if source:
                            sources.add(source)
        else:
            if isinstance(data, dict) and isinstance(data.get("results"), list):
                results = data["results"]
            elif isinstance(data, list):
                results = data
            else:
                raise ValueError(
                    f"{path} was not understood: it is not a scan result "
                    '(no "secrets" list, nor the older "results" list)'
                )
            for item in results:
                listed += 1
                if not isinstance(item, dict) or "value" not in item:
                    continue
                entries += 1
                if not _is_cleanable(item["value"]):
                    continue
                values.append(item["value"])
                _add_file(file_paths, file_map, item.get("file"))
                source = _commit_source(item.get("commit"))
                if source:
                    sources.add(source)

        if listed and not entries:
            raise ValueError(
                f"{path} was not understood: it lists {listed} {kind} but "
                'none holds a "value"'
            )

        return LoadSecretsResult(
            secrets=_longest_first(values),
            file_paths=file_paths,
            file_map=file_map,
            source=_source_of(sources),
        )

    def _group_secrets_into_patterns(self, secrets: List[str]) -> List[str]:
        """Group secrets into regex patterns (batches of 100)."""
        patterns = []
        batch = []

        for secret in secrets:
            batch.append(re.escape(secret))

            if len(batch) >= 100:
                patterns.append("|".join(batch))
                batch = []

        if batch:
            patterns.append("|".join(batch))

        return patterns

    def _select_best_tool(self) -> str:
        """Select the best available tool."""
        if has_filter_repo():
            return "filter-repo"
        elif has_bfg():
            return "bfg"
        else:
            return "filter-branch"


# Module-level convenience functions (delegates to Cleaner static methods)
def load_secrets_from_jsonl(path: str) -> LoadSecretsResult:
    """Load secrets from a JSONL file and detect source."""
    return Cleaner.load_secrets_from_jsonl(path)


def load_secrets_from_json(path: str) -> LoadSecretsResult:
    """Load secrets from a JSON scan result file and detect source."""
    return Cleaner.load_secrets_from_json(path)
