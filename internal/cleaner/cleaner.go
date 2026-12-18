package cleaner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	scannerPkg "github.com/Drilmo/git-secret-scanner/internal/scanner"
)

// CleanOptions holds cleaning options
type CleanOptions struct {
	Tool      string          // auto, filter-repo, bfg, filter-branch
	Source    string          // current, history, both
	FilePaths map[string]bool // Files to clean (only these files will be modified for current files)
	DryRun    bool
	// Force lets git-filter-repo rewrite a repository that is not a fresh
	// clone (--force). The TUI sets it once the user has confirmed.
	Force bool
	// NoBackup skips the backup that a history rewrite writes first: a git
	// bundle of every ref, outside the repository.
	NoBackup bool
	// BackupDir is the folder of that bundle. By default, it is the folder
	// that holds the repository (above the main work tree), or the temp
	// folder when that one is not writable.
	BackupDir  string
	OnProgress func(step, total int, message string)
}

// CleanResult holds cleaning results
type CleanResult struct {
	Tool           string
	Source         string
	SecretsRemoved int
	PatternsUsed   int
	FilesModified  int // Number of current files modified
	Success        bool
	Message        string
	// BackupBundle is the git bundle of every ref, outside the repository,
	// written before the history was rewritten. It still holds the secrets.
	// It is "" with NoBackup, and when nothing was rewritten.
	BackupBundle   string
	DryRun         bool
	PreviewSecrets []string // First few secrets (masked) for preview
	// OriginURL is the URL of the "origin" remote when the history rewrite
	// removed it (git-filter-repo does), so that it can be added back.
	OriginURL string
}

// Cleaner performs git history cleaning
type Cleaner struct{}

// New creates a new Cleaner
func New() *Cleaner {
	return &Cleaner{}
}

// HasFilterRepo checks if git-filter-repo is installed
func HasFilterRepo() bool {
	cmd := exec.Command("git", "filter-repo", "--version")
	return cmd.Run() == nil
}

// HasBFG checks if BFG is installed
func HasBFG() bool {
	_, _, problem := bfgCommand()
	return problem == ""
}

// bfgJar is the BFG jar that is run with java when there is no bfg command.
const bfgJar = "bfg.jar"

// bfgCommand returns the command that runs BFG: bfg when it runs, else java
// -jar with the absolute path of bfg.jar in the current folder, since the
// clean runs BFG in the repository's folder. When neither runs, problem says
// why and what to do; it is "" otherwise.
func bfgCommand() (name string, args []string, problem string) {
	if exec.Command("bfg", "--version").Run() == nil {
		return "bfg", nil, ""
	}
	jar, err := filepath.Abs(bfgJar)
	if err != nil {
		return "", nil, fmt.Sprintf("BFG was not found: %v", err)
	}
	if info, err := os.Stat(jar); err != nil || !info.Mode().IsRegular() {
		return "", nil, fmt.Sprintf("BFG was not found: install it (brew install bfg), or put bfg.jar in %s, the folder gitsecret was started from.", filepath.Dir(jar))
	}
	if out, err := exec.Command("java", "-jar", jar, "--version").CombinedOutput(); err != nil {
		msg := fmt.Sprintf("%s is there, but java -jar %s --version failed: %v", jar, bfgJar, err)
		if tail := outputTail(string(out), 3); tail != "" {
			msg += "\n" + tail
		}
		return "", nil, msg + "\nInstall Java 8 or later (java on PATH), or install bfg (brew install bfg)."
	}
	return "java", []string{"-jar", jar}, ""
}

// GetAvailableTools returns list of available cleaning tools
func GetAvailableTools() map[string]bool {
	return map[string]bool{
		"filter-repo":   HasFilterRepo(),
		"bfg":           HasBFG(),
		"filter-branch": true, // Always available
	}
}

// Clean performs the cleaning operation
func (c *Cleaner) Clean(repoPath string, secrets []string, opts CleanOptions) (*CleanResult, error) {
	if len(secrets) == 0 {
		return &CleanResult{
			Success: true,
			Message: "No secrets to clean",
			DryRun:  opts.DryRun,
		}, nil
	}

	// Default source to "both"
	source := opts.Source
	if source == "" {
		source = "both"
	}

	// Select tool for history cleaning
	tool := opts.Tool
	if tool == "" || tool == "auto" {
		tool = selectBestTool()
	}

	// Group secrets into patterns
	patterns := groupSecretsIntoPatterns(secrets)

	// For dry run, prepare preview and return early
	if opts.DryRun {
		preview := make([]string, 0, min(10, len(secrets)))
		for i, s := range secrets {
			if i >= 10 {
				break
			}
			preview = append(preview, maskSecret(s))
		}

		var msg string
		switch source {
		case "current":
			msg = fmt.Sprintf("[DRY-RUN] Would clean %d secrets in current files only", len(secrets))
		case "history":
			msg = fmt.Sprintf("[DRY-RUN] Would clean %d secrets in git history using %s", len(secrets), tool)
		default:
			msg = fmt.Sprintf("[DRY-RUN] Would clean %d secrets in current files + git history using %s", len(secrets), tool)
		}

		return &CleanResult{
			Tool:           tool,
			Source:         source,
			SecretsRemoved: len(secrets),
			PatternsUsed:   len(patterns),
			Success:        true,
			Message:        msg,
			DryRun:         true,
			PreviewSecrets: preview,
		}, nil
	}

	rewriteHistory := source == "history" || source == "both"
	cleanFiles := source == "current" || source == "both"

	steps, step := 0, 0
	if rewriteHistory {
		steps++
		if tool != "filter-repo" {
			steps++
		}
	}
	if cleanFiles {
		steps++
	}
	progress := func(message string) {
		step++
		if opts.OnProgress != nil {
			opts.OnProgress(step, steps, message)
		}
	}

	result := &CleanResult{Success: true}
	var filesModified int
	bare := false

	// History first: the current files are only changed once it succeeded.
	if rewriteHistory {
		// Before anything is touched, refuse what the rewrite would lose or
		// get wrong.
		repo, refused := checkCanRewrite(repoPath, tool, source == "both", opts.FilePaths)
		if refused != "" {
			return &CleanResult{Tool: tool, Source: source, Message: refused}, nil
		}
		bare = repo.bare
		// Read now: git-filter-repo removes the origin remote.
		originURL := originRemoteURL(repoPath)

		progress(fmt.Sprintf("Cleaning git history using %s with %d patterns", tool, len(patterns)))
		var err error
		result, err = c.rewriteHistory(repoPath, tool, secrets, patterns, repo, opts)
		if err != nil {
			return nil, err
		}

		// Drop the old history, which holds the secrets. git-filter-repo
		// has already done it (reflog expire, then gc --prune=now).
		if result.Success && tool != "filter-repo" {
			progress("Running git gc...")
			cmd := exec.Command("git", "reflog", "expire", "--expire=now", "--all")
			cmd.Dir = repoPath
			cmd.Run()

			cmd = exec.Command("git", "gc", "--prune=now", "--aggressive")
			cmd.Dir = repoPath
			cmd.Run()
		}

		if originURL != "" && originRemoteURL(repoPath) == "" {
			result.OriginURL = originURL
		}
	}

	// A bare repository has no current files: its top folder holds the git
	// files themselves.
	if result.Success && cleanFiles && !bare {
		progress("Cleaning current files...")
		var err error
		filesModified, err = c.cleanCurrentFiles(repoPath, secrets, opts.FilePaths)
		if err != nil {
			result.Success = false
			result.Message = fmt.Sprintf("Failed to clean current files: %v", err)
		} else if left := filesWithSecrets(repoPath, secrets, opts.FilePaths); len(left) > 0 {
			// git-filter-repo and BFG reset the tracked files: check what is
			// left on disk instead of trusting the rewrite.
			result.Success = false
			result.Message = fmt.Sprintf("These files still contain secrets, clean them by hand: %s", strings.Join(left, ", "))
			if rewriteHistory {
				result.Message = fmt.Sprintf("Git history was rewritten with %s, but these files still contain secrets, clean them by hand: %s", tool, strings.Join(left, ", "))
			}
		}
	}

	result.Tool = tool
	result.Source = source
	result.SecretsRemoved = len(secrets)
	result.PatternsUsed = len(patterns)
	result.FilesModified = filesModified
	result.DryRun = false

	// Update message based on source
	if result.Success {
		switch source {
		case "current":
			result.Message = fmt.Sprintf("Successfully cleaned %d secrets in %d files (current files only)", len(secrets), filesModified)
		case "history":
			result.Message = fmt.Sprintf("Successfully cleaned %d secrets in git history using %s", len(secrets), tool)
		default:
			result.Message = fmt.Sprintf("Successfully cleaned %d secrets in %d files + git history using %s", len(secrets), filesModified, tool)
		}
	}
	if result.BackupBundle != "" {
		result.Message += "\n" + BackupAdvice(result.BackupBundle)
	}

	return result, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maskSecret(value string) string {
	if len(value) <= 4 {
		return "****"
	}
	maskLen := len(value) - 4
	if maskLen > 16 {
		maskLen = 16
	}
	return value[:2] + strings.Repeat("*", maskLen) + value[len(value)-2:]
}

func selectBestTool() string {
	if HasFilterRepo() {
		return "filter-repo"
	}
	if HasBFG() {
		return "bfg"
	}
	return "filter-branch"
}

// Group secrets into regex patterns (max 100 per pattern)
func groupSecretsIntoPatterns(secrets []string) []string {
	// Sort by length (longest first)
	sorted := make([]string, len(secrets))
	copy(sorted, secrets)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i]) > len(sorted[j])
	})

	var patterns []string
	batchSize := 100

	for i := 0; i < len(sorted); i += batchSize {
		end := i + batchSize
		if end > len(sorted) {
			end = len(sorted)
		}

		batch := sorted[i:end]
		escaped := make([]string, len(batch))
		for j, s := range batch {
			escaped[j] = regexp.QuoteMeta(s)
		}

		pattern := "(" + strings.Join(escaped, "|") + ")"
		patterns = append(patterns, pattern)
	}

	return patterns
}

// cleanCurrentFiles replaces secrets in current files without rewriting git history
// Only files listed in allowedFiles will be modified (if nil, no files are modified)
func (c *Cleaner) cleanCurrentFiles(repoPath string, secrets []string, allowedFiles map[string]bool) (int, error) {
	filesModified := 0

	// If no allowed files specified, don't modify anything
	if allowedFiles == nil || len(allowedFiles) == 0 {
		return 0, nil
	}

	// Only process files that are in the allowed list
	for filePath := range allowedFiles {
		// Build full path
		fullPath := filepath.Join(repoPath, filePath)

		// Check if file exists
		info, err := os.Stat(fullPath)
		if err != nil {
			continue // Skip files that don't exist
		}

		// Skip directories
		if info.IsDir() {
			continue
		}

		// Skip large files (> 1MB)
		if info.Size() > 1024*1024 {
			continue
		}

		// Read file content
		content, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}

		// Check if file contains any secrets and replace them
		modified := false
		contentStr := string(content)
		for _, secret := range secrets {
			if strings.Contains(contentStr, secret) {
				contentStr = strings.ReplaceAll(contentStr, secret, "***REMOVED***")
				modified = true
			}
		}

		// Write back if modified
		if modified {
			if err := os.WriteFile(fullPath, []byte(contentStr), info.Mode()); err != nil {
				continue
			}
			filesModified++
		}
	}

	return filesModified, nil
}

// repoState is what checkCanRewrite found out about the repository.
type repoState struct {
	bare  bool     // no work tree: only the history is rewritten
	dirty []string // listed tracked files with uncommitted changes
}

// checkCanRewrite checks, before anything is touched, that tool can rewrite
// the history of repoPath without losing work or leaving secrets behind.
// When it cannot, it returns a message that says why and what to do.
// keepListed allows uncommitted changes in the listed files (source both:
// they are set aside, put back, then cleaned).
func checkCanRewrite(repoPath, tool string, keepListed bool, files map[string]bool) (repoState, string) {
	var repo repoState
	cannot := func(err error) (repoState, string) {
		return repoState{}, fmt.Sprintf("Cannot check the repository: %v", err)
	}

	isBare, err := gitOutput(repoPath, "rev-parse", "--is-bare-repository")
	if err != nil {
		return cannot(err)
	}
	repo.bare = isBare == "true"

	// A shallow clone: the rewrite would make its oldest commits roots (the
	// history is cut there), and its bundle could not be cloned, as their
	// parents are missing (git bundle verify does not see it).
	if shallow, err := gitOutput(repoPath, "rev-parse", "--is-shallow-repository"); err != nil {
		return cannot(err)
	} else if shallow == "true" {
		return repo, refusal("The repository is a shallow clone: its oldest commits lack their parents, so rewriting would cut the history there, and its backup (git bundle) could not be restored.", nil,
			"Fetch the whole history first (git fetch --unshallow), then run Clean again.")
	}

	if repo.bare {
		// No work tree, so no work to lose.
		return repo, detachedHeadRefusal(repoPath, tool)
	}

	// The stash entries are a reflog: the reflog expiry after the rewrite
	// would drop them, ours and that of older git-filter-repo versions
	// (2.38, for one).
	if _, err := gitOutput(repoPath, "rev-parse", "-q", "--verify", "refs/stash"); err == nil {
		return repo, refusal("You have stash entries (git stash list), which rewriting history would drop.", nil,
			"Apply or drop your stash entries first (git stash pop, or git stash drop), then run Clean again.")
	}

	// The paths of git status and of the scan results are relative to the
	// top level.
	where, err := gitOutput(repoPath, "rev-parse", "--show-toplevel", "--show-prefix")
	if err != nil {
		return cannot(err)
	}
	if top, prefix, _ := strings.Cut(where, "\n"); prefix != "" {
		return repo, refusal(fmt.Sprintf("The repository path is the subfolder %s of the repository, and the clean works on the whole repository.", prefix), nil,
			fmt.Sprintf("Set the repository path to the top level, %s, then run Clean again.", top))
	}

	// What an interrupted clean set aside may be the only copy of some work.
	dir, err := gitPath(repoPath, setAsideDirName)
	if err != nil {
		return cannot(err)
	}
	if _, err := os.Lstat(dir); err == nil {
		return repo, refusal(fmt.Sprintf("An earlier clean was interrupted, and its copy of your uncommitted changes is still in %s.", dir), nil,
			"Put back what you need (see README.txt there), delete that folder, then run Clean again.")
	}

	for _, op := range []struct{ file, name, abort string }{
		{"MERGE_HEAD", "merge", "git merge --abort"},
		{"CHERRY_PICK_HEAD", "cherry-pick", "git cherry-pick --abort"},
		{"REVERT_HEAD", "revert", "git revert --abort"},
		{"sequencer", "cherry-pick or revert", "git cherry-pick --abort, or git revert --abort"},
		{"rebase-merge", "rebase", "git rebase --abort"},
		{"rebase-apply", "rebase or git am", "git rebase --abort, or git am --abort"},
	} {
		p, err := gitPath(repoPath, op.file)
		if err != nil {
			return cannot(err)
		}
		if _, err := os.Lstat(p); err == nil {
			return repo, refusal(fmt.Sprintf("A %s is in progress, and rewriting history would lose it.", op.name), nil,
				fmt.Sprintf("Finish it, or abort it (%s), then run Clean again.", op.abort))
		}
	}

	// After the operations in progress: a stopped rebase also detaches HEAD,
	// and its message says how to get out of it.
	if msg := detachedHeadRefusal(repoPath, tool); msg != "" {
		return repo, msg
	}

	changed, unmerged, err := trackedChanges(repoPath)
	if err != nil {
		return cannot(err)
	}
	if len(unmerged) > 0 {
		return repo, refusal("These files have unresolved conflicts:", unmerged,
			"Resolve them and commit, or undo what caused them, then run Clean again.")
	}

	flagged, err := flaggedFiles(repoPath)
	if err != nil {
		return cannot(err)
	}
	if len(flagged) > 0 {
		return repo, refusal("These files are marked assume-unchanged or skip-worktree, so git status hides their local changes, which rewriting history could discard:", flagged,
			"Clear the flags (git update-index --no-assume-unchanged <file>, or --no-skip-worktree <file>; for a sparse checkout, git sparse-checkout disable), commit or undo the changes, then run Clean again.")
	}

	// Source history does not clean the current files: a listed file put
	// back as it was would still hold the secrets.
	var listed map[string]bool
	if keepListed {
		listed = files
	}
	if outside := notInList(changed, listed); len(outside) > 0 {
		return repo, refusal("These files have uncommitted changes, which rewriting history would discard:", outside,
			"Commit or undo these changes (see git status), then run Clean again. Untracked files do not matter.")
	}
	repo.dirty = changed
	return repo, ""
}

// detachedHeadRefusal refuses a detached HEAD for the tools that leave it
// behind. git-filter-repo moves a detached HEAD to the new history. The other
// tools only rewrite the branches and tags: HEAD would stay on the old
// commits, secrets included.
func detachedHeadRefusal(repoPath, tool string) string {
	if tool == "filter-repo" {
		return ""
	}
	if _, err := gitOutput(repoPath, "symbolic-ref", "-q", "HEAD"); err != nil {
		return refusal("HEAD is detached, and this tool would leave it on the old commits, which hold the secrets.", nil,
			"Check out a branch first (git switch <branch>), then run Clean again.")
	}
	return ""
}

// refusal is the message of a clean refused before anything was touched:
// the problem, the files concerned (at most 10), and what to do.
func refusal(problem string, files []string, todo string) string {
	const limit = 10
	var sb strings.Builder
	sb.WriteString("Nothing was changed. " + problem)
	for i, f := range files {
		if i == limit {
			fmt.Fprintf(&sb, "\n  ... and %d more", len(files)-limit)
			break
		}
		sb.WriteString("\n  " + f)
	}
	sb.WriteString("\n" + todo)
	return sb.String()
}

// historyTool runs tool on repoPath. It is a variable so that a test can
// fake a tool that fails after it changed refs.
var historyTool = func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
	switch tool {
	case "filter-repo":
		return c.cleanWithFilterRepo(repoPath, patterns, opts)
	case "bfg":
		return c.cleanWithBFG(repoPath, secrets, opts)
	default:
		return c.cleanWithFilterBranch(repoPath, patterns, opts)
	}
}

// toolProblem says why tool cannot run, and what to do, or "" when it can. It
// is a variable so that a test can fake an installed tool.
var toolProblem = func(tool string) string {
	switch tool {
	case "bfg":
		_, _, problem := bfgCommand()
		return problem
	case "filter-repo":
		if !HasFilterRepo() {
			return "git-filter-repo was not found: install it (brew install git-filter-repo, or pip install git-filter-repo)."
		}
	}
	return ""
}

// rewriteHistory rewrites every branch and tag with tool, once
// checkCanRewrite has passed. It first refuses a tool that cannot run, so that
// no backup is written, nor change set aside, for nothing. Unless
// opts.NoBackup, it then writes a git bundle of every ref outside the
// repository (backupRepository), and changes nothing when it cannot. The
// uncommitted changes of repo.dirty are set
// aside and the tracked files reset to HEAD, so that the tool sees a clean
// work tree: git filter-branch refuses any other, and git-filter-repo
// --force would discard the changes. They are put back afterwards. When the
// tool fails without having changed any ref, the index is put back too, and
// the repository is as it was: the bundle is then deleted, as it would only
// be one more copy of the secrets.
func (c *Cleaner) rewriteHistory(repoPath, tool string, secrets, patterns []string, repo repoState, opts CleanOptions) (*CleanResult, error) {
	if problem := toolProblem(tool); problem != "" {
		return &CleanResult{Message: refusal(problem, nil,
			"Fix that, or choose another history tool, then run Clean again.")}, nil
	}

	// Before anything is changed.
	var bundle string
	if !opts.NoBackup {
		var refused string
		if bundle, refused = backupRepository(repoPath, repo.bare, opts.BackupDir); refused != "" {
			return &CleanResult{Message: refused}, nil
		}
	}
	unchanged := func() {
		if bundle != "" {
			os.Remove(bundle)
			bundle = ""
		}
	}

	kept, err := setAside(repoPath, repo.dirty)
	if err != nil {
		unchanged()
		return &CleanResult{
			Message: fmt.Sprintf("Cannot set aside the uncommitted changes: %v. Nothing was changed.", err),
		}, nil
	}

	before, errBefore := refsAndHead(repoPath)
	result, err := historyTool(c, repoPath, tool, secrets, patterns, opts)
	if err != nil {
		// The tools only return an error before they run.
		kept.restore(true)
		unchanged()
		return nil, err
	}

	partly := false
	if !result.Success {
		after, errAfter := refsAndHead(repoPath)
		partly = errBefore != nil || errAfter != nil || after != before
		if !partly {
			unchanged()
		}
	}
	result.BackupBundle = bundle

	// The old index stages the old files, secrets included: it is only put
	// back when no ref changed.
	restoreErr := kept.restore(!result.Success && !partly)
	switch {
	case partly:
		result.Message = fmt.Sprintf("History was partly rewritten with %s, then it failed: %s", tool, result.Message)
		if !repo.bare {
			if out, err := runTool(repoPath, nil, "git", "reset", "-q"); err != nil {
				result.Message += "\n" + toolFailure("git reset", err, out).Message
			} else {
				result.Message += "\nThe index now matches the new HEAD: check git status before you commit."
			}
		}
	case !result.Success && restoreErr == nil && !repo.bare:
		result.Message += "\nCurrent files were not changed."
	}
	if restoreErr != nil {
		result.Success = false
		result.Message += fmt.Sprintf("\nCould not put back the uncommitted changes of %s: %v\nTheir copies are in %s.",
			strings.Join(repo.dirty, ", "), restoreErr, kept.dir)
	}
	return result, nil
}

// refsAndHead describes every ref and HEAD, to tell whether a failed tool
// changed any.
func refsAndHead(repoPath string) (string, error) {
	refs, err := gitOutput(repoPath, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return "", err
	}
	head, _ := gitOutput(repoPath, "rev-parse", "-q", "--verify", "HEAD") // "" before the first commit
	return refs + "\nHEAD " + head, nil
}

func (c *Cleaner) cleanWithFilterRepo(repoPath string, patterns []string, opts CleanOptions) (*CleanResult, error) {
	lines := make([]string, len(patterns))
	for i, pattern := range patterns {
		lines[i] = fmt.Sprintf("regex:%s==>***REMOVED***", pattern)
	}
	replacementsFile, err := writeTempFile("gitsecret-replacements-*.txt", lines)
	if err != nil {
		return nil, err
	}
	defer os.Remove(replacementsFile)

	args := []string{"filter-repo", "--replace-text", replacementsFile}
	if opts.Force {
		args = append(args, "--force")
		// When a previous run is more than a day old, filter-repo asks on
		// stdin whether this run continues it, and fails without an answer:
		// make it a new run.
		if ran, err := gitPath(repoPath, "filter-repo/already_ran"); err == nil {
			os.Remove(ran)
		}
	}

	out, err := runTool(repoPath, nil, "git", args...)
	if err != nil {
		return toolFailure("git-filter-repo", err, out), nil
	}

	return &CleanResult{
		Success: true,
		Message: "Successfully cleaned with git-filter-repo",
	}, nil
}

func (c *Cleaner) cleanWithBFG(repoPath string, secrets []string, opts CleanOptions) (*CleanResult, error) {
	replacementsFile, err := writeTempFile("gitsecret-bfg-*.txt", secrets)
	if err != nil {
		return nil, err
	}
	defer os.Remove(replacementsFile)

	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, err
	}

	name, args, problem := bfgCommand()
	if problem != "" {
		return &CleanResult{Message: problem}, nil
	}
	// --no-blob-protection: by default BFG leaves the files of the HEAD
	// commit as they are, so the secrets would stay in the last commit.
	args = append(args, "--no-blob-protection", "--replace-text", replacementsFile, absRepo)
	out, err := runTool(repoPath, nil, name, args...)
	if err != nil {
		return toolFailure("BFG", err, out), nil
	}

	// BFG rewrites the refs, not the index nor the working tree: bring the
	// tracked files to the rewritten HEAD. They have no uncommitted changes
	// (Clean checked it, or set them aside). A bare repository has neither.
	if isBare, _ := gitOutput(repoPath, "rev-parse", "--is-bare-repository"); isBare != "true" {
		if out, err := runTool(repoPath, nil, "git", "reset", "-q", "--hard"); err != nil {
			return toolFailure("git reset --hard after BFG", err, out), nil
		}
	}

	return &CleanResult{
		Success: true,
		Message: "Successfully cleaned with BFG",
	}, nil
}

func (c *Cleaner) cleanWithFilterBranch(repoPath string, patterns []string, opts CleanOptions) (*CleanResult, error) {
	// The patterns reach perl through the environment, so no quote, slash or
	// $ of a secret goes through the shell or the s/// delimiter. perl -pi
	// behaves the same with GNU and BSD tools (sed -i does not, and sed's
	// basic regexps have no "|"), and regexp.QuoteMeta's escapes are valid
	// in perl. Symlinks are skipped: perl -pi would turn them into files.
	env := []string{"FILTER_BRANCH_SQUELCH_WARNING=1"}
	var subst strings.Builder
	for i, pattern := range patterns {
		name := fmt.Sprintf("GITSECRET_PATTERN_%d", i)
		env = append(env, name+"="+pattern)
		fmt.Fprintf(&subst, " s/$ENV{%s}/***REMOVED***/g;", name)
	}
	filter := `git ls-files -z | xargs -0 -r perl -pi -e 'BEGIN { @ARGV = grep { -f && !-l } @ARGV }` + subst.String() + `' --`

	out, err := runTool(repoPath, env, "git", "filter-branch", "-f",
		"--tree-filter", filter, "--tag-name-filter", "cat", "--", "--all")
	if err != nil {
		return toolFailure("git-filter-branch", err, out), nil
	}

	// filter-branch keeps the old history under refs/original/: delete it,
	// or the secrets stay reachable.
	if out, err := deleteOriginalRefs(repoPath); err != nil {
		return toolFailure("Deleting refs/original after git-filter-branch", err, out), nil
	}

	return &CleanResult{
		Success: true,
		Message: "Successfully cleaned with git-filter-branch (slow method)",
	}, nil
}

// deleteOriginalRefs deletes the refs/original/ backup refs that git
// filter-branch leaves.
func deleteOriginalRefs(repoPath string) (string, error) {
	out, err := runTool(repoPath, nil, "git", "for-each-ref", "--format=%(refname)", "refs/original/")
	if err != nil {
		return out, err
	}
	for _, ref := range strings.Fields(out) {
		if out, err := runTool(repoPath, nil, "git", "update-ref", "-d", ref); err != nil {
			return out, err
		}
	}
	return "", nil
}

// runTool runs name with args in dir, with env added to the environment,
// and returns its combined output. The history tools must not write to the
// terminal, where the TUI is drawing.
func runTool(dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// toolFailure is the result of a failed tool run, with the end of its output.
func toolFailure(tool string, err error, out string) *CleanResult {
	msg := fmt.Sprintf("%s failed: %v", tool, err)
	if tail := outputTail(out, 12); tail != "" {
		msg += "\n" + tail
	}
	return &CleanResult{Success: false, Message: msg}
}

// outputTail returns the last n non-blank lines of a tool's output.
// Progress lines end with a carriage return: they count as lines.
func outputTail(out string, n int) string {
	var lines []string
	for _, line := range strings.FieldsFunc(out, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if line = strings.TrimRight(line, " \t"); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// writeTempFile writes lines to a new temp file that only the user can read
// (it holds the secrets) and returns its path.
func writeTempFile(pattern string, lines []string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(strings.Join(lines, "\n") + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// gitOutput runs git with args in repoPath and returns its output without
// the final newline. The error holds git's own message.
func gitOutput(repoPath string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return "", fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("git %s: %v", args[0], err)
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

// gitPath returns the path of name in the repository's git directory.
func gitPath(repoPath, name string) (string, error) {
	p, err := gitOutput(repoPath, "rev-parse", "--git-path", name)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(repoPath, p)
	}
	return p, nil
}

// trackedChanges returns the tracked paths with uncommitted changes, staged
// or not, relative to the repository root (a rename gives both paths), and
// those with unresolved conflicts. Untracked and ignored files are left
// out: a history rewrite does not touch them.
func trackedChanges(repoPath string) (changed, unmerged []string, err error) {
	out, err := gitOutput(repoPath, "status", "--porcelain=v1", "-z", "--untracked-files=no")
	if err != nil {
		return nil, nil, err
	}

	entries := strings.Split(out, "\x00")
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if len(entry) < 4 {
			continue
		}
		status, path := entry[:2], entry[3:]
		changed = append(changed, path)
		if strings.Contains(status, "U") || status == "AA" || status == "DD" {
			unmerged = append(unmerged, path)
		}
		// "XY to\0from\0": the source of a rename is changed too (it is
		// gone); the source of a copy is not.
		if strings.ContainsAny(status, "RC") && i+1 < len(entries) {
			i++
			if strings.Contains(status, "R") {
				changed = append(changed, entries[i])
			}
		}
	}
	return changed, unmerged, nil
}

// flaggedFiles returns the tracked files marked assume-unchanged or
// skip-worktree, with their flags: git status does not show their changes.
func flaggedFiles(repoPath string) ([]string, error) {
	out, err := gitOutput(repoPath, "ls-files", "-v", "-z")
	if err != nil {
		return nil, err
	}
	var flagged []string
	for _, entry := range strings.Split(out, "\x00") {
		if len(entry) < 3 {
			continue
		}
		// The tag of git ls-files -v: S for skip-worktree, lowercase for
		// assume-unchanged (s for both).
		var flags string
		switch tag := entry[0]; {
		case tag == 'S':
			flags = "skip-worktree"
		case tag == 's':
			flags = "assume-unchanged, skip-worktree"
		case tag >= 'a' && tag <= 'z':
			flags = "assume-unchanged"
		default:
			continue
		}
		flagged = append(flagged, fmt.Sprintf("%s (%s)", entry[2:], flags))
	}
	return flagged, nil
}

// notInList returns the paths that are not in files, sorted, without
// duplicates.
func notInList(paths []string, files map[string]bool) []string {
	listed := make(map[string]bool, len(files))
	for f := range files {
		listed[filepath.ToSlash(filepath.Clean(f))] = true
	}
	seen := make(map[string]bool)
	var out []string
	for _, p := range paths {
		if !listed[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// originRemoteURL returns the URL of the "origin" remote, or "" if there is
// none.
func originRemoteURL(repoPath string) string {
	url, err := gitOutput(repoPath, "config", "--get", "remote.origin.url")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(url)
}

// filesWithSecrets returns the regular files of the list that still contain
// one of the secrets, sorted.
func filesWithSecrets(repoPath string, secrets []string, files map[string]bool) []string {
	var left []string
	for p := range files {
		full := filepath.Join(repoPath, p)
		if info, err := os.Stat(full); err != nil || !info.Mode().IsRegular() {
			continue
		}
		content, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		for _, s := range secrets {
			if s != "" && bytes.Contains(content, []byte(s)) {
				left = append(left, p)
				break
			}
		}
	}
	sort.Strings(left)
	return left
}

// keptFile is a file set aside by setAside.
type keptFile struct {
	path    string // relative to the repository root
	exists  bool
	content []byte
	mode    os.FileMode
}

// setAsideDirName is the folder of the git directory where setAside keeps a
// copy of what it set aside, until restore has put it back: if the clean is
// interrupted (terminal closed, killed), the work is not lost.
const setAsideDirName = "gitsecret-setaside"

// setAsideState is what setAside saved, for restore.
type setAsideState struct {
	repoPath  string
	dir       string // the copy on disk; "" when nothing was set aside
	files     []keptFile
	indexPath string
	index     []byte
}

// setAside saves the working-tree content of paths, and the index, in
// memory and on disk, then resets the tracked files to HEAD. With no paths
// it changes nothing.
func setAside(repoPath string, paths []string) (*setAsideState, error) {
	s := &setAsideState{repoPath: repoPath}
	if len(paths) == 0 {
		return s, nil
	}
	for _, p := range paths {
		full := filepath.Join(repoPath, filepath.FromSlash(p))
		info, err := os.Lstat(full)
		if os.IsNotExist(err) {
			s.files = append(s.files, keptFile{path: p})
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", p)
		}
		content, err := os.ReadFile(full)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, keptFile{path: p, exists: true, content: content, mode: info.Mode().Perm()})
	}

	indexPath, err := gitPath(repoPath, "index")
	if err != nil {
		return nil, err
	}
	index, err := os.ReadFile(indexPath)
	if err != nil {
		return nil, err
	}
	s.indexPath, s.index = indexPath, index

	dir, err := gitPath(repoPath, setAsideDirName)
	if err != nil {
		return nil, err
	}
	if err := s.save(dir); err != nil {
		return nil, fmt.Errorf("save a copy in %s: %v", dir, err)
	}
	s.dir = dir

	// Every tracked file with uncommitted changes is in s.files, so this
	// loses nothing. It leaves untracked files alone.
	if out, err := runTool(repoPath, nil, "git", "reset", "-q", "--hard"); err != nil {
		s.restore(true)
		return nil, fmt.Errorf("git reset --hard: %v: %s", err, outputTail(out, 5))
	}
	return s, nil
}

// save writes what s holds to dir, a new folder, for the user to recover by
// hand if the clean is interrupted before restore. On failure it leaves no
// folder.
func (s *setAsideState) save(dir string) (err error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()

	var absent []string
	for _, f := range s.files {
		if !f.exists {
			absent = append(absent, f.path)
			continue
		}
		full := filepath.Join(dir, "files", filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(full, f.content, f.mode); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "index"), s.index, 0o600); err != nil {
		return err
	}
	readme := "gitsecret set your uncommitted changes aside here while it rewrote the history.\n" +
		"If this folder is still here, they may not have been put back:\n" +
		"- files/ holds the files as they were in the work tree.\n" +
		"- index is a copy of " + s.indexPath + ", staged changes included.\n"
	if len(absent) > 0 {
		readme += "- These files did not exist in the work tree: " + strings.Join(absent, ", ") + "\n"
	}
	readme += "Delete this folder once you have what you need.\n"
	return os.WriteFile(filepath.Join(dir, "README.txt"), []byte(readme), 0o600)
}

// restore writes back the files set aside and, with index, the index. Once
// all is back, it deletes the copy on disk.
func (s *setAsideState) restore(index bool) error {
	var errs []error
	for _, f := range s.files {
		full := filepath.Join(s.repoPath, filepath.FromSlash(f.path))
		if !f.exists {
			if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.WriteFile(full, f.content, f.mode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Chmod(full, f.mode); err != nil {
			errs = append(errs, err)
		}
	}
	if index && s.indexPath != "" {
		if err := os.WriteFile(s.indexPath, s.index, 0o644); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && s.dir != "" {
		if err := os.RemoveAll(s.dir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// LoadSecretsResult holds secrets and detected source
type LoadSecretsResult struct {
	Secrets   []string
	FilePaths []string        // List of file paths containing secrets
	FileMap   map[string]bool // Map of file paths for quick lookup
	Source    string          // "current", "history", or "both"
}

// LoadSecretsFromJSONL loads secrets from a JSONL file and detects source
func LoadSecretsFromJSONL(path string) (*LoadSecretsResult, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	values := make(map[string]bool)
	filePaths := make(map[string]bool)
	hasCurrent := false
	hasHistory := false
	fileScanner := bufio.NewScanner(file)

	for fileScanner.Scan() {
		var entry scannerPkg.StreamEntry
		if err := json.Unmarshal(fileScanner.Bytes(), &entry); err != nil {
			continue
		}
		if entry.Value != "" && !strings.Contains(entry.Value, "REMOVED") {
			values[entry.Value] = true

			// Track file path for current files
			if entry.File != "" {
				filePaths[entry.File] = true
			}

			// Detect source from commit field
			if entry.Commit == "current" {
				hasCurrent = true
			} else if entry.Commit != "" {
				hasHistory = true
			}
		}
	}

	secrets := make([]string, 0, len(values))
	for v := range values {
		secrets = append(secrets, v)
	}

	paths := make([]string, 0, len(filePaths))
	for p := range filePaths {
		paths = append(paths, p)
	}

	// Determine source
	source := "both"
	if hasCurrent && !hasHistory {
		source = "current"
	} else if hasHistory && !hasCurrent {
		source = "history"
	}

	return &LoadSecretsResult{
		Secrets:   secrets,
		FilePaths: paths,
		FileMap:   filePaths,
		Source:    source,
	}, nil
}

// LoadSecretsFromJSON loads secrets from a JSON scan result file and detects source
func LoadSecretsFromJSON(path string) (*LoadSecretsResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var result scannerPkg.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}

	// Detect source from commits in history and collect file paths
	hasCurrent := false
	hasHistory := false
	filePaths := make(map[string]bool)

	for _, secret := range result.Secrets {
		// Track file path
		if secret.File != "" {
			filePaths[secret.File] = true
		}

		for _, h := range secret.History {
			for _, commit := range h.Commits {
				if commit == "current" {
					hasCurrent = true
				} else if commit != "" {
					hasHistory = true
				}
			}
		}
	}

	paths := make([]string, 0, len(filePaths))
	for p := range filePaths {
		paths = append(paths, p)
	}

	// Determine source
	source := "both"
	if hasCurrent && !hasHistory {
		source = "current"
	} else if hasHistory && !hasCurrent {
		source = "history"
	}

	return &LoadSecretsResult{
		Secrets:   scannerPkg.GetAllValues(&result),
		FilePaths: paths,
		FileMap:   filePaths,
		Source:    source,
	}, nil
}
