package scanner

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CreateOutputFile creates, or truncates, a scan results file. The file
// holds the secret values in clear text: only the user may read it, even
// when it existed before with a wider mode (the mode given to os.OpenFile
// only applies to a new file).
func CreateOutputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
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
	dir, name := filepath.Split(abs)

	top := exec.Command("git", "rev-parse", "--show-toplevel")
	top.Dir = dir
	out, err := top.Output()
	if err != nil {
		return ""
	}

	// Exit status 0: ignored, 1: not ignored, others: an error.
	check := exec.Command("git", "check-ignore", "-q", "--", name)
	check.Dir = dir
	var exitErr *exec.ExitError
	if err := check.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		return ""
	}
	return filepath.Clean(strings.TrimRight(string(out), "\r\n"))
}
