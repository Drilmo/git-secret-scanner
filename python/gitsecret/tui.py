"""
Interactive Terminal UI for GitSecret Scanner.

Provides a complete interactive CLI experience using Python standard library only.
Supports scan, analyze, clean, and tool checking workflows.
"""

import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional, List, Dict, Any

from .config import Config, load, load_auto, default_config
from .scanner import Scanner, ScanOptions, ScanResult, open_private
from .analyzer import Analyzer, AnalyzeOptions
from .cleaner import (
    Cleaner,
    CleanOptions,
    LoadSecretsResult,
    has_filter_repo,
    has_bfg,
    get_available_tools,
)
from .styles import (
    render_logo,
    title,
    subtitle,
    bold,
    success,
    error,
    warning,
    muted,
    key_style,
    value_style,
    success_box,
    error_box,
)


def prompt(text: str, default: str = "") -> str:
    """Prompt user for input with optional default value."""
    if default:
        prompt_text = f"{text} [{default}]: "
    else:
        prompt_text = f"{text}: "

    result = input(prompt_text).strip()
    return result if result else default


def prompt_choice(text: str, options: List[str], default: int = 0) -> int:
    """Prompt user to choose from numbered options."""
    print()
    print(title(text))
    for i, option in enumerate(options, 1):
        print(f"{i}. {option}")

    while True:
        try:
            choice = input(f"Choose [1-{len(options)}] (default {default + 1}): ").strip()
            if not choice:
                return default
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return idx
            else:
                print(error(f"Invalid choice. Please enter a number between 1 and {len(options)}."))
        except ValueError:
            print(error("Invalid input. Please enter a number."))


def prompt_confirm(text: str, default: bool = True) -> bool:
    """Prompt user for yes/no confirmation."""
    default_str = "Y/n" if default else "y/N"
    result = input(f"{text} [{default_str}]: ").strip().lower()

    if not result:
        return default
    return result in ("y", "yes")


def _clear_screen() -> None:
    """Clear the terminal screen."""
    os.system("clear" if os.name == "posix" else "cls")


def output_path_for_mode(path: str, scan_mode: str) -> str:
    """Path of the scan output, like the Go startScan: a stream scan writes
    JSONL (.jsonl), a full or fast scan JSON (.json). Analyze and Clean
    pick their reader from that extension."""
    if scan_mode == "stream":
        if path.endswith(".jsonl"):
            return path
        if path.endswith(".json"):
            return path[: -len(".json")] + ".jsonl"
        return path + ".jsonl"
    if path.endswith(".json"):
        return path
    if path.endswith(".jsonl"):
        return path[: -len(".jsonl")] + ".json"
    return path + ".json"


def save_scan_result(result: ScanResult, path: str) -> None:
    """Write a full scan result to path, like the Go saveResultToFile: the
    bare ScanResult.to_dict() object, indented by two spaces, in UTF-8.

    Non-ASCII characters are escaped (json.dumps ensure_ascii, as in the
    JSONL lines the scanner writes): a file name that is not valid UTF-8
    then cannot make the write fail. The JSON is built before the file is
    opened. Raises OSError when the file cannot be written.

    The file holds the secret values in clear: it is written with mode 0600
    (open_private), also when it already existed with other permissions.
    """
    text = json.dumps(result.to_dict(), indent=2)
    with open_private(path, encoding="utf-8", newline="\n") as f:
        f.write(text)


def scan_file_exposure_warning(path: str) -> Optional[str]:
    """The warning to show after a scan when its output file holds the secret
    values in clear (it always does) inside a git repository, without being
    ignored there: the file could be committed, and publish every secret
    again. None when the directory of path is not in a git work tree, when
    git ignores the file (git check-ignore exits with status 0), or when git
    is missing or fails: only "inside a work tree and not ignored" (exit
    status 1) warns. A file git already tracks is not reported as ignored.
    """
    try:
        directory, name = os.path.split(os.path.abspath(path))
        # The real directory: git compares the path with its own spelling of
        # the work tree, which is a real path.
        directory = os.path.realpath(directory)
        top = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--show-toplevel"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
        if top.returncode != 0:
            return None
        ignored = subprocess.run(
            ["git", "-C", directory, "check-ignore", "-q", "--", os.path.join(directory, name)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if ignored.returncode != 1:
        return None
    toplevel = os.fsdecode(top.stdout).strip()
    return (
        f"{path} holds the secret values in clear and is inside the git repository "
        f"{toplevel} without being ignored. Do not commit it: add it to .gitignore, "
        "or save it outside the repository, and delete it when you are done."
    )


def _shell_quote(path: str) -> str:
    """path as one word of a shell command line (POSIX quoting; a Windows path
    is shown as it is)."""
    return shlex.quote(path) if os.name == "posix" else path


def run_scan(
    scanner: Scanner,
    repo_path: str,
    scan_mode: str,
    source: str,
    output_file: str,
    options: ScanOptions,
) -> Optional[ScanResult]:
    """Run the scan chosen in the Scan menu and write output_file, like the
    Go startScan.

    scan_mode is "full", "stream" or "fast"; source is "both", "current"
    or "history". In stream mode the scanner writes the JSONL itself and
    None is returned. In full and fast modes the ScanResult is written as
    JSON (save_scan_result) and returned. output_file is used as given
    (see output_path_for_mode). Raises OSError when it cannot be written.
    """
    if scan_mode == "stream":
        if source == "current":
            scanner.scan_current_stream(repo_path, output_file)
        elif source == "history":
            scanner.scan_stream(repo_path, output_file, options)
        else:
            scanner.scan_both_stream(repo_path, output_file, options)
        return None

    if source == "current":
        result = scanner.scan_current(repo_path)
    elif source == "history":
        result = scanner.scan(repo_path, options)
    else:
        result = scanner.scan_both(repo_path, options)
    save_scan_result(result, output_file)
    return result


def load_scan_file(path: str) -> LoadSecretsResult:
    """Read the secrets to clean from a scan file, like the Go TUI: a
    .jsonl file is a stream scan, any other file a full scan JSON.

    Raises ValueError when the file is not understood (see
    Cleaner.load_secrets_from_json and load_secrets_from_jsonl).
    """
    if path.endswith(".jsonl"):
        return Cleaner.load_secrets_from_jsonl(path)
    return Cleaner.load_secrets_from_json(path)


def clean_options(loaded: LoadSecretsResult, tool: str, dry_run: bool) -> CleanOptions:
    """Options of the clean the Clean menu runs on the secrets loaded from a
    scan file (load_scan_file), like the Go startClean: the source detected
    in the file, its files as the only current files to rewrite, the tool
    chosen ("auto", "filter-repo", "bfg" or "filter-branch").

    The menu runs a real clean (dry_run False) only after the user typed
    "yes" to a confirmation that says history is rewritten: force is then
    set (see CleanOptions.force; git-filter-repo refuses any repository that
    is not a fresh clone without it). A dry run is not forced and changes
    nothing. The backup bundle is kept (no_backup False): Cleaner.clean writes
    it, outside the repository, before it rewrites history.
    """
    return CleanOptions(
        tool=tool,
        source=loaded.source,
        file_paths={fp: True for fp in loaded.file_paths},
        dry_run=dry_run,
        force=not dry_run,
    )


def _show_menu() -> int:
    """Show main menu and return user's choice."""
    _clear_screen()
    print(render_logo())
    print()

    options = [
        "Scan Repository",
        "Analyze Results",
        "Clean History",
        "Check Tools",
        "Quit",
    ]

    return prompt_choice("Main Menu", options, default=0)


def _scan_workflow() -> None:
    """Interactive scan workflow."""
    _clear_screen()
    print(title("Scan Repository"))
    print()

    try:
        # Get scan parameters
        repo_path = prompt("Repository path", default=".")

        # Validate repo path
        if not os.path.isdir(repo_path):
            print(error(f"Repository path '{repo_path}' does not exist."))
            input("Press Enter to continue...")
            return

        print()
        scan_mode_idx = prompt_choice(
            "Select scan mode",
            [
                "Full (slower, complete results)",
                "Stream (faster, large repos)",
                "Fast (fastest, regex only)",
            ],
            default=0,
        )
        scan_mode = ["full", "stream", "fast"][scan_mode_idx]

        print()
        source_idx = prompt_choice(
            "Select source to scan",
            [
                "Both (commits and working dir)",
                "Current (working dir only)",
                "History (commits only)",
            ],
            default=0,
        )
        source = ["both", "current", "history"][source_idx]

        branch = prompt("Git branch or ref", default="--all")

        # Determine default output file based on scan mode
        default_output = "secrets.jsonl" if scan_mode == "stream" else "secrets.json"
        output_file = prompt("Output file", default=default_output)
        # Like the Go TUI: the extension follows the mode, so that Analyze
        # and Clean, which pick their reader from it, read the file back.
        output_file = output_path_for_mode(output_file, scan_mode)

        config_path = prompt("Config file path (or empty for defaults)", default="")

        print()
        print(muted("Starting scan..."))
        print()

        # Load config
        if config_path:
            try:
                config = load(config_path)
            except Exception as e:
                print(error(f"Failed to load config: {e}"))
                config = default_config()
        else:
            config = load_auto()

        # Run scan
        scanner = Scanner(config)

        def on_progress(msg: str) -> None:
            print(muted(f"  {msg}"))

        options = ScanOptions(
            branch=branch,
            config_path=config_path,
            on_progress=on_progress,
        )

        # Run the scan and write its output file
        try:
            result = run_scan(scanner, repo_path, scan_mode, source, output_file, options)
        except OSError as e:
            print()
            print(error(f"Could not write the scan results to {output_file}: {e}"))
            input("Press Enter to continue...")
            return

        # For non-stream modes, we have a result object
        if result is not None:
            print()
            print(success_box("Scan Complete!"))
            print()
            print(f"Secrets found:    {result.secrets_found}")
            print(f"Total values:     {result.total_values}")
            print(f"Repository:       {result.repository}")
            print(f"Branch:           {result.branch}")
            print(f"Output file:      {output_file}")

            # Show top 5 secrets by frequency
            if result.secrets:
                print()
                print(subtitle("Top 5 Secrets"))
                secret_counts = {}
                for secret in result.secrets:
                    secret_counts[secret.key] = secret_counts.get(secret.key, 0) + 1

                top_secrets = sorted(
                    secret_counts.items(), key=lambda x: x[1], reverse=True
                )[:5]
                for i, (secret, count) in enumerate(top_secrets, 1):
                    print(f"  {i}. {key_style(secret)} ({count} occurrences)")
        else:
            # Stream mode - show summary
            print()
            print(success_box("Stream Scan Complete!"))
            print()
            print(f"Results written to: {output_file}")
            print(
                muted(
                    "Note: Stream mode writes JSONL format for large repositories."
                )
            )

        # The output file holds the secret values in clear (it is written
        # with mode 0600): tell when it sits, not ignored, in a git
        # repository, where it could be committed.
        exposure = scan_file_exposure_warning(output_file)
        if exposure:
            print()
            print(warning(exposure))

        print()
        input("Press Enter to continue...")

    except KeyboardInterrupt:
        print()
        print(warning("Scan cancelled."))
        input("Press Enter to continue...")
    except Exception as e:
        print(error(f"Scan failed: {e}"))
        input("Press Enter to continue...")


def _analyze_workflow() -> None:
    """Interactive analyze workflow."""
    _clear_screen()
    print(title("Analyze Results"))
    print()

    try:
        # Get analysis parameters
        input_file = prompt("Input file", default="secrets.json")

        # Validate input file
        if not os.path.isfile(input_file):
            print(error(f"Input file '{input_file}' does not exist."))
            input("Press Enter to continue...")
            return

        csv_output = prompt("CSV output file", default="secrets_analysis.csv")

        print()
        print(muted("Running analysis..."))
        print()

        # Detect format and load
        analyzer = Analyzer()
        options = AnalyzeOptions()

        if input_file.endswith(".jsonl"):
            analysis = analyzer.analyze_jsonl(input_file, options)
        else:
            analysis = analyzer.analyze_json(input_file, options)

        # Display results
        print(success_box("Analysis Complete!"))
        print()
        print(f"Total entries:      {analysis.stats.total_entries}")
        print(f"Unique secrets:     {analysis.stats.unique_secrets}")
        print(f"Unique values:      {analysis.stats.unique_values}")

        # Show top 5 authors
        if analysis.stats.top_authors:
            print()
            print(subtitle("Top 5 Authors"))
            for i, author_stat in enumerate(analysis.stats.top_authors[:5], 1):
                print(f"  {i}. {author_stat.author} ({author_stat.count} secrets)")

        # Show top 5 changed secrets
        if analysis.secrets:
            print()
            print(subtitle("Top 5 Changed Secrets"))
            for i, secret in enumerate(analysis.secrets[:5], 1):
                print(f"  {i}. {key_style(secret.key)} ({secret.change_count} changes)")

        # Export CSV
        try:
            from .analyzer import export_csv

            export_csv(analysis, csv_output)
            print()
            print(success(f"CSV exported to {csv_output}"))
        except Exception as e:
            print(error(f"Failed to export CSV: {e}"))

        print()
        input("Press Enter to continue...")

    except KeyboardInterrupt:
        print()
        print(warning("Analysis cancelled."))
        input("Press Enter to continue...")
    except Exception as e:
        print(error(f"Analysis failed: {e}"))
        input("Press Enter to continue...")


def _print_rewrite_unknown_notice() -> None:
    """What the user cannot see when clean() ends without a result (Ctrl-C, or
    an exception) during a history rewrite: it may be done or half done, and
    the backup bundle written before it holds the old history, secrets
    included."""
    print(warning("History may already have been rewritten, and the old commits deleted."))
    print(warning("Check git status and git log --all before running Clean again."))
    print(warning("The backup bundle written before the rewrite, if it got that far, is the file"))
    print(warning("*-before-clean-*.bundle next to the repository, or in " + tempfile.gettempdir() + "."))
    print(warning("It still holds the secrets: git clone <bundle> <new folder> restores the old history."))


def _clean_workflow() -> None:
    """Interactive clean workflow."""
    _clear_screen()
    print(title("Clean History"))
    print()

    cleaning = False  # a history rewrite is running: Ctrl-C may leave it half done
    try:
        # Get clean parameters
        scan_file = prompt("Scan results file", default="secrets.json")

        # Validate scan file
        if not os.path.isfile(scan_file):
            print(error(f"Scan file '{scan_file}' does not exist."))
            input("Press Enter to continue...")
            return

        # Read the scan file before anything else: a file that is not
        # understood must stop the clean here, not end in "No secrets to
        # clean" shown as a success.
        try:
            loaded = load_scan_file(scan_file)
        except ValueError as e:
            print(error(f"Cannot clean: {e}"))
            input("Press Enter to continue...")
            return

        if not loaded.secrets:
            print(warning(f"No secret to clean: {scan_file} lists none."))
            input("Press Enter to continue...")
            return

        print(muted(f"{len(loaded.secrets)} secret(s) to clean (source: {loaded.source})"))
        print()

        repo_path = prompt("Repository path", default=".")

        # Validate repo path
        if not os.path.isdir(repo_path):
            print(error(f"Repository path '{repo_path}' does not exist."))
            input("Press Enter to continue...")
            return

        print()
        available_tools = get_available_tools()
        tool_options = ["Auto (detect best available)"]

        if available_tools.get("filter-repo"):
            tool_options.append("git-filter-repo (recommended)")
        if available_tools.get("bfg"):
            tool_options.append("BFG Repo-Cleaner")
        tool_options.append("git-filter-branch (slow)")

        tool_idx = prompt_choice("Select cleaning tool", tool_options, default=0)

        if tool_idx == 0:
            tool = "auto"
        elif "filter-repo" in tool_options[tool_idx]:
            tool = "filter-repo"
        elif "BFG" in tool_options[tool_idx]:
            tool = "bfg"
        else:
            tool = "filter-branch"

        print()
        dry_run = prompt_confirm("Dry run (no actual changes)", default=True)

        if not dry_run:
            print()
            if loaded.source == "current":
                print(warning("IMPORTANT: This will replace the secrets in the current files the scan listed."))
                print(warning("Git history is not changed."))
            else:
                print(warning("IMPORTANT: This will rewrite git history!"))
                print(warning("Every commit containing one of these secrets is rewritten, on every branch and tag."))
                if loaded.source == "history":
                    print(warning("Uncommitted changes to tracked files are not allowed: commit them first."))
                else:
                    print(warning("Uncommitted changes are only allowed in the files the scan listed: commit the others first."))
                print(warning("The clean stops, and changes nothing, if the repository has stash entries,"))
                print(warning("other worktrees, or a rebase, merge, cherry-pick, revert or bisect in progress."))
                print(warning("Before it rewrites anything, the clean writes a backup bundle of the whole repository"))
                print(warning("(a git bundle) outside it, next to it or in the temp directory, and changes nothing if it cannot."))
                print(warning("That file still holds the secrets: keep it private, and delete it once the clean is checked."))
                print(warning("You will then have to force push (git push --force --all, git push --force --tags),"))
                print(warning("and every collaborator will have to clone the repository again."))
            print()
            confirm = input("Type 'yes' to confirm: ").strip().lower()
            if confirm != "yes":
                print(warning("Clean operation cancelled."))
                input("Press Enter to continue...")
                return

        print()
        print(muted("Starting clean operation..."))
        print()

        # Run clean on the secrets loaded above, with the options the tests
        # use too (clean_options).
        cleaner = Cleaner()
        options = clean_options(loaded, tool, dry_run)

        cleaning = not dry_run and loaded.source != "current"  # the rewrite of history
        clean_result = cleaner.clean(repo_path, loaded.secrets, options)
        cleaning = False

        # Display results
        print()
        if clean_result.success:
            print(success_box("Clean Complete!"))
        else:
            print(error_box("Clean Failed!"))

        print()
        print(f"Tool used:         {clean_result.tool}")
        print(f"Secrets processed: {clean_result.secrets_removed}")
        print(f"Files modified:    {clean_result.files_modified}")
        print(f"Dry run:           {'Yes' if dry_run else 'No'}")

        if clean_result.backup_bundle:
            # Given whether the clean succeeded or not: after a failure it is
            # what brings the old history back.
            bundle = clean_result.backup_bundle
            print(f"Backup:            {bundle}")
            print(muted(f"                   Restore it with: git clone {_shell_quote(bundle)} <new folder>"))
            print(muted("                   This file still holds the secrets: keep it private, and delete it once the clean is checked."))

        if clean_result.preview_secrets and dry_run:
            print()
            print(subtitle("Sample Secrets (would be removed)"))
            for i, secret in enumerate(clean_result.preview_secrets[:5], 1):
                print(f"  {i}. {secret}")

        if not dry_run and clean_result.success:
            print()
            print(subtitle("Next Steps"))
            print("1. Review the changes: git log, git diff, etc.")
            print("2. Test thoroughly in a test environment")
            print("3. Force push to remove secrets from remote (if needed):")
            print("   git push --force --all")
            print("   git push --force --tags")
            if clean_result.tool == "filter-repo":
                print("   git-filter-repo removes the 'origin' remote: add it back first (git remote add origin <url>).")
            print("4. Notify team about the rewritten history")

        if clean_result.message:
            print()
            print(muted(f"Status: {clean_result.message}"))

        print()
        input("Press Enter to continue...")

    except KeyboardInterrupt:
        print()
        print(warning("Clean cancelled."))
        if cleaning:
            _print_rewrite_unknown_notice()
        input("Press Enter to continue...")
    except Exception as e:
        print(error(f"Clean failed: {e}"))
        if cleaning:
            # clean() raised instead of returning a result: the backup bundle
            # it may have written is not in a result either.
            _print_rewrite_unknown_notice()
        import traceback

        print(traceback.format_exc())
        input("Press Enter to continue...")


def _check_tools_workflow() -> None:
    """Show status of available tools."""
    _clear_screen()
    print(title("Check Tools"))
    print()

    tools = [
        ("git-filter-repo", has_filter_repo(), "Recommended tool for cleaning history"),
        (
            "BFG Repo-Cleaner",
            has_bfg(),
            "Fast alternative for large repos",
        ),
        (
            "git-filter-branch",
            True,
            "Built-in Git tool (slow, not recommended)",
        ),
    ]

    print(subtitle("Tool Status"))
    print()

    available = []
    for tool_name, is_available, description in tools:
        status = success("OK") if is_available else error("NOT FOUND")
        print(f"{status}  {bold(tool_name)}")
        print(f"      {muted(description)}")
        print()
        if is_available:
            available.append(tool_name)

    if available:
        print(success(f"Available tools: {', '.join(available)}"))
    else:
        print(warning("No cleaning tools found. Please install git-filter-repo:"))
        print(muted("  pip install git-filter-repo"))
        print(muted("  # or"))
        print(muted("  brew install bfg"))

    print()
    input("Press Enter to continue...")


def run() -> None:
    """Main entry point - run the interactive TUI."""
    try:
        while True:
            choice = _show_menu()

            if choice == 0:  # Scan Repository
                _scan_workflow()
            elif choice == 1:  # Analyze Results
                _analyze_workflow()
            elif choice == 2:  # Clean History
                _clean_workflow()
            elif choice == 3:  # Check Tools
                _check_tools_workflow()
            elif choice == 4:  # Quit
                _clear_screen()
                print(muted("Goodbye!"))
                break

    except KeyboardInterrupt:
        print()
        print(warning("Interrupted by user."))
        sys.exit(0)
    except Exception as e:
        print(error(f"Unexpected error: {e}"))
        import traceback

        print(traceback.format_exc())
        sys.exit(1)


if __name__ == "__main__":
    run()
