package scanner

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CreateOutputFile creates a scan results file, replacing an existing one.
// The file holds the secret values in clear text: only the user may read it,
// even when it existed before with a wider mode (the mode given to
// os.OpenFile only applies to a new file).
func CreateOutputFile(path string) (*os.File, error) {
	// A new file rather than the old one truncated: a descriptor opened on
	// the old file while others could read it, or another hard link to it,
	// does not see the new results. When the folder forbids the removal,
	// the old file is reused below.
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// Only a regular file: never chmod or truncate a device or a pipe the
	// path leads to.
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
		// The mode first, then the truncation: when the chmod fails, the
		// old content is left as it was.
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

// repoEnvVars point git at a repository other than the one of its working
// folder (git rev-parse --local-env-vars, plus GIT_QUARANTINE_PATH). A git
// hook exports some of them.
var repoEnvVars = map[string]bool{
	"GIT_QUARANTINE_PATH":              true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_CONFIG":                       true,
	"GIT_CONFIG_PARAMETERS":            true,
	"GIT_CONFIG_COUNT":                 true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
	"GIT_IMPLICIT_WORK_TREE":           true,
	"GIT_GRAFT_FILE":                   true,
	"GIT_INDEX_FILE":                   true,
	"GIT_NO_REPLACE_OBJECTS":           true,
	"GIT_REPLACE_REF_BASE":             true,
	"GIT_PREFIX":                       true,
	"GIT_SHALLOW_FILE":                 true,
	"GIT_COMMON_DIR":                   true,
}

// envWithoutRepoVars returns the environment without the variables that
// point git at a given repository (repoEnvVars).
func envWithoutRepoVars() []string {
	var env []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !repoEnvVars[k] {
			env = append(env, kv)
		}
	}
	return env
}

// ExposedInWorkTree returns the top level of the git work tree that holds
// path when git does not ignore path there, so that a git add could commit
// it (git never ignores a tracked file). It returns "" when path is in no
// work tree (a .git folder is in none), when git ignores it, or when git
// cannot tell.
func ExposedInWorkTree(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	// Where the data lands, not where a symlink to it is.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	dir, name := filepath.Split(abs)
	env := envWithoutRepoVars()

	top := exec.Command("git", "rev-parse", "--show-toplevel")
	top.Dir = dir
	top.Env = env
	out, err := top.Output()
	if err != nil {
		return ""
	}

	// Exit status 0: ignored, 1: not ignored, others: an error.
	check := exec.Command("git", "check-ignore", "-q", "--", name)
	check.Dir = dir
	check.Env = env
	var exitErr *exec.ExitError
	if err := check.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		return ""
	}
	return filepath.Clean(strings.TrimRight(string(out), "\r\n"))
}
