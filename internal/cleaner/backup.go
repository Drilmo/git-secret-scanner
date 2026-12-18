package cleaner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// backupRepository writes every ref of repoPath, with all their history, to
// a new git bundle outside the repository, that only the user can read, and
// checks it with git bundle verify. The bundle goes to dir when it is set;
// otherwise to the folder that holds the repository (see defaultBackupDir),
// or to the temp folder when that one is not writable. It never goes in a
// work tree nor in a git directory, where git add -A would pick it up: a
// folder that is in one is skipped, whoever chose it. It returns the path of
// the bundle or, when it could not write a complete one, a refusal: then it
// leaves no file behind, and the repository is as it was.
func backupRepository(repoPath string, bare bool, dir string) (bundle, refused string) {
	cannot := func(err error) (string, string) {
		return "", refusal(fmt.Sprintf("Cannot write a backup of the repository (git bundle) before the clean: %v", err), nil,
			"The history is only rewritten once its backup is written: fix this (disk space, folder permissions), then run Clean again.")
	}

	// git bundle refuses to write an empty bundle.
	refs, err := gitOutput(repoPath, "for-each-ref", "--count=1", "--format=%(refname)")
	if err != nil {
		return cannot(err)
	}
	if refs == "" {
		// A detached HEAD alone still has commits, and git bundle --all
		// takes HEAD.
		if _, err := gitOutput(repoPath, "rev-parse", "-q", "--verify", "HEAD"); err != nil {
			return "", refusal("The repository has no commits, so it has no history to clean.", nil,
				"Run Clean on the results of a scan of the current files only (source Current).")
		}
	}

	parent, name, err := defaultBackupDir(repoPath, bare)
	if err != nil {
		return cannot(err)
	}
	dirs := []string{outsideGit(parent), os.TempDir()}
	if dir != "" {
		dirs = []string{dir}
	}
	var f *os.File
	var errs []error
	for _, d := range dirs {
		if g := enclosingGit(d); g != "" {
			errs = append(errs, fmt.Errorf("%s is inside the git repository %s", d, g))
			continue
		}
		if f, err = createBundleFile(d, name, time.Now()); err == nil {
			break
		}
		errs = append(errs, err)
	}
	if f == nil {
		return cannot(errors.Join(errs...))
	}
	bundle = f.Name()

	// git writes the bundle to the file opened above, so that it is never
	// readable by others, not even while it is written.
	cmd := exec.Command("git", "bundle", "create", "-", "--all")
	cmd.Dir = repoPath
	cmd.Stdout = f
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(bundle)
		if tail := outputTail(stderr.String(), 5); tail != "" {
			err = fmt.Errorf("%v: %s", err, tail)
		}
		return cannot(fmt.Errorf("git bundle create: %w", err))
	}

	if out, err := runTool(repoPath, nil, "git", "bundle", "verify", bundle); err != nil {
		os.Remove(bundle)
		if tail := outputTail(out, 5); tail != "" {
			err = fmt.Errorf("%v: %s", err, tail)
		}
		return cannot(fmt.Errorf("git bundle verify: %w", err))
	}
	return bundle, ""
}

// defaultBackupDir returns the folder for the backup bundle of repoPath, and
// the name of the repository: the folder that holds its top level (its git
// directory when it is bare). For a linked work tree inside the main one, it
// is the folder that holds the main one. That folder may still be in a work
// tree or a git directory (of a superproject, of a bare repository that holds
// its work trees...): backupRepository goes up out of it with outsideGit.
func defaultBackupDir(repoPath string, bare bool) (dir, name string, err error) {
	var top string
	if bare {
		top, err = gitOutput(repoPath, "rev-parse", "--absolute-git-dir")
	} else {
		top, err = gitOutput(repoPath, "rev-parse", "--show-toplevel")
	}
	if err != nil {
		return "", "", err
	}
	top = filepath.Clean(top)

	// The main work tree holds the common git directory, .git.
	common, err := gitOutput(repoPath, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(common) {
		common = filepath.Join(repoPath, common)
	}
	if abs, err := filepath.Abs(common); err == nil {
		common = abs
	}
	if resolved, err := filepath.EvalSymlinks(common); err == nil {
		common = resolved
	}
	common = filepath.Clean(common)
	if filepath.Base(common) == ".git" {
		if mainTree := filepath.Dir(common); within(filepath.Dir(top), mainTree) {
			top = mainTree
		}
	}

	name = strings.TrimSuffix(filepath.Base(top), ".git")
	if name == "" || name == "." || strings.ContainsAny(name, `/\`) {
		name = "repository"
	}
	return filepath.Dir(top), name, nil
}

// within reports whether path is dir or is inside it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// enclosingGit returns the git directory or the work tree that git finds dir
// in, or "" when dir is in neither (or git cannot tell). A file written there
// would be in a repository: untracked in a work tree, where git add -A
// commits it.
func enclosingGit(dir string) string {
	if in, err := gitOutput(dir, "rev-parse", "--is-inside-git-dir"); err == nil && in == "true" {
		if g, err := gitOutput(dir, "rev-parse", "--absolute-git-dir"); err == nil {
			return g
		}
	}
	if top, err := gitOutput(dir, "rev-parse", "--show-toplevel"); err == nil && top != "" {
		return top
	}
	return ""
}

// outsideGit returns dir, or the nearest folder above it that is in no work
// tree and no git directory: the folder that holds a submodule is in its
// superproject, and a bare repository may hold its work trees.
func outsideGit(dir string) string {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for {
		g := enclosingGit(dir)
		// Only upwards: with GIT_DIR set, every folder is "in" the same one.
		next := filepath.Dir(g)
		if g == "" || next == dir || !within(dir, next) {
			return dir
		}
		dir = next
	}
}

// createBundleFile creates in dir a new file named
// <name>-before-clean-<date>-<time>.bundle (with -2, -3... before .bundle
// when that one exists) that only the user can read: the bundle holds the
// secrets.
func createBundleFile(dir, name string, now time.Time) (*os.File, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	base := filepath.Join(abs, name+"-before-clean-"+now.Format("20060102-150405"))
	for i := 1; ; i++ {
		path := base + ".bundle"
		if i > 1 {
			path = fmt.Sprintf("%s-%d.bundle", base, i)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil || !errors.Is(err, os.ErrExist) || i == 100 {
			return f, err
		}
	}
}

// BackupAdvice says where the backup bundle of a clean is, how to restore
// the repository from it, and that it must be deleted once the clean has
// been checked.
func BackupAdvice(bundle string) string {
	return "Backup of the repository before the clean: " + bundle + "\n" +
		"To restore it: git clone " + shellArg(bundle) + " <new folder>\n" +
		"It still holds the secrets: delete it once you have checked the clean."
}

// shellArg quotes arg for a POSIX shell (cmd.exe and PowerShell on Windows)
// when it has a character outside a safe set.
func shellArg(arg string) string {
	if strings.IndexFunc(arg, func(r rune) bool {
		return !(r == '/' || r == '.' || r == '_' || r == '-' || r == '+' || r == ':' || r == '@' || r == ',' || r == '=' || unicode.IsLetter(r) || unicode.IsDigit(r))
	}) < 0 {
		return arg
	}
	if runtime.GOOS == "windows" {
		return `"` + arg + `"`
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
