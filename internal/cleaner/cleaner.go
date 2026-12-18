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
	Force      bool
	NoBackup   bool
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
	BackupBranch   string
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
	cmd := exec.Command("bfg", "--version")
	if cmd.Run() == nil {
		return true
	}
	// Try java -jar bfg.jar
	cmd = exec.Command("java", "-jar", "bfg.jar", "--version")
	return cmd.Run() == nil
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

	// A history rewrite resets the tracked files. Before anything is
	// touched, refuse to run over uncommitted changes, except in the files
	// that the clean rewrites itself: those are set aside and put back.
	var dirty []string
	var originURL string
	if rewriteHistory {
		var err error
		dirty, err = trackedChanges(repoPath)
		if err != nil {
			return &CleanResult{
				Tool:    tool,
				Source:  source,
				Message: fmt.Sprintf("Cannot check the repository for uncommitted changes: %v", err),
			}, nil
		}
		if outside := notInList(dirty, opts.FilePaths); len(outside) > 0 {
			return &CleanResult{
				Tool:    tool,
				Source:  source,
				Message: uncommittedMessage(outside),
			}, nil
		}
		originURL = originRemoteURL(repoPath)
	}

	// Create backup unless disabled (only for history cleaning)
	var backupBranch string
	if !opts.NoBackup && rewriteHistory {
		backupBranch = fmt.Sprintf("backup-before-clean-%d", os.Getpid())
		cmd := exec.Command("git", "branch", backupBranch)
		cmd.Dir = repoPath
		cmd.Run()
	}

	steps := 1
	if rewriteHistory {
		steps = 2
		if cleanFiles {
			steps = 3
		}
	}

	result := &CleanResult{Success: true}
	var filesModified int

	// History first: the current files are only changed once it succeeded.
	if rewriteHistory {
		if opts.OnProgress != nil {
			opts.OnProgress(1, steps, fmt.Sprintf("Cleaning git history using %s with %d patterns", tool, len(patterns)))
		}
		var err error
		result, err = c.rewriteHistory(repoPath, tool, secrets, patterns, dirty, opts)
		if err != nil {
			return nil, err
		}

		// Run git gc after history rewrite
		if result.Success {
			if opts.OnProgress != nil {
				opts.OnProgress(2, steps, "Running git gc...")
			}
			cmd := exec.Command("git", "reflog", "expire", "--expire=now", "--all")
			cmd.Dir = repoPath
			cmd.Run()

			cmd = exec.Command("git", "gc", "--prune=now", "--aggressive")
			cmd.Dir = repoPath
			cmd.Run()
		} else if cleanFiles {
			result.Message += "\nCurrent files were not changed."
		}

		if originURL != "" && originRemoteURL(repoPath) == "" {
			result.OriginURL = originURL
		}
	}

	if result.Success && cleanFiles {
		if opts.OnProgress != nil {
			opts.OnProgress(steps, steps, "Cleaning current files...")
		}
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
	result.BackupBranch = backupBranch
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

// rewriteHistory rewrites every branch and tag with tool. dirty lists the
// tracked files with uncommitted changes, all of them in the clean's list.
// Their content is set aside and the tracked files are reset to HEAD, so
// that the tool sees a clean working tree: git filter-branch refuses any
// other, and git-filter-repo --force would discard the changes. The content
// is put back afterwards; when the rewrite fails, the index is put back too,
// and the repository is as it was.
func (c *Cleaner) rewriteHistory(repoPath, tool string, secrets, patterns, dirty []string, opts CleanOptions) (*CleanResult, error) {
	kept, err := setAside(repoPath, dirty)
	if err != nil {
		return &CleanResult{
			Message: fmt.Sprintf("Cannot set aside the uncommitted changes: %v. Nothing was changed.", err),
		}, nil
	}

	var result *CleanResult
	switch tool {
	case "filter-repo":
		result, err = c.cleanWithFilterRepo(repoPath, patterns, opts)
	case "bfg":
		result, err = c.cleanWithBFG(repoPath, secrets, opts)
	default:
		result, err = c.cleanWithFilterBranch(repoPath, patterns, opts)
	}
	if err != nil {
		kept.restore(true)
		return nil, err
	}

	if err := kept.restore(!result.Success); err != nil {
		result.Success = false
		result.Message += fmt.Sprintf("\nCould not put back the uncommitted changes of %s: %v", strings.Join(dirty, ", "), err)
	}
	return result, nil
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

	// --no-blob-protection: by default BFG leaves the files of the HEAD
	// commit as they are, so the secrets would stay in the last commit.
	out, err := runTool(repoPath, nil, "bfg", "--no-blob-protection", "--replace-text", replacementsFile, absRepo)
	if err != nil {
		return toolFailure("BFG", err, out), nil
	}

	// BFG rewrites the refs, not the index nor the working tree: bring the
	// tracked files to the rewritten HEAD. They have no uncommitted changes
	// (Clean checked it, or set them aside).
	if out, err := runTool(repoPath, nil, "git", "reset", "-q", "--hard"); err != nil {
		return toolFailure("git reset --hard after BFG", err, out), nil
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

// gitPath returns the path of name in the repository's git directory.
func gitPath(repoPath, name string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "--git-path", name)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse --git-path %s: %w", name, err)
	}
	p := strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(p) {
		p = filepath.Join(repoPath, p)
	}
	return p, nil
}

// trackedChanges returns the tracked paths with uncommitted changes, staged
// or not, relative to the repository root; a rename gives both paths.
// Untracked and ignored files are left out: a history rewrite does not
// touch them.
func trackedChanges(repoPath string) ([]string, error) {
	cmd := exec.Command("git", "status", "--porcelain=v1", "-z", "--untracked-files=no")
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("git status: %v: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("git status: %v", err)
	}

	var paths []string
	entries := strings.Split(string(out), "\x00")
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if len(entry) < 4 {
			continue
		}
		paths = append(paths, entry[3:])
		// "XY to\0from\0": the source of a rename is changed too (it is
		// gone); the source of a copy is not.
		status := entry[:2]
		if strings.ContainsAny(status, "RC") && i+1 < len(entries) {
			i++
			if strings.Contains(status, "R") {
				paths = append(paths, entries[i])
			}
		}
	}
	return paths, nil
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

// uncommittedMessage explains why Clean refuses to rewrite history.
func uncommittedMessage(paths []string) string {
	const limit = 10
	shown, more := paths, ""
	if len(paths) > limit {
		shown = paths[:limit]
		more = fmt.Sprintf("\n  ... and %d more", len(paths)-limit)
	}
	return fmt.Sprintf("Nothing was changed. These files have uncommitted changes, which rewriting history would discard:\n  %s%s\nCommit or undo these changes (see git status), then run Clean again. Untracked files do not matter.",
		strings.Join(shown, "\n  "), more)
}

// originRemoteURL returns the URL of the "origin" remote, or "" if there is
// none.
func originRemoteURL(repoPath string) string {
	cmd := exec.Command("git", "config", "--get", "remote.origin.url")
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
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

// setAsideState is what setAside saved, for restore.
type setAsideState struct {
	repoPath  string
	files     []keptFile
	indexPath string
	index     []byte
}

// setAside saves the working-tree content of paths, and the index, then
// resets the tracked files to HEAD. With no paths it changes nothing.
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

	// Every tracked file with uncommitted changes is in s.files, so this
	// loses nothing. It leaves untracked files alone.
	if out, err := runTool(repoPath, nil, "git", "reset", "-q", "--hard"); err != nil {
		s.restore(true)
		return nil, fmt.Errorf("git reset --hard: %v: %s", err, outputTail(out, 5))
	}
	return s, nil
}

// restore writes back the files set aside and, with index, the index.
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
