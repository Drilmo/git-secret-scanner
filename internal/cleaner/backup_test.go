package cleaner

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeToolsInstalled makes Clean find every history tool installed until the
// end of the test.
func fakeToolsInstalled(t *testing.T) {
	t.Helper()
	saved := toolProblem
	t.Cleanup(func() { toolProblem = saved })
	toolProblem = func(string) string { return "" }
}

// fakeHistoryTool runs tool instead of the history tools until the end of
// the test, which then needs none of them installed.
func fakeHistoryTool(t *testing.T, tool func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error)) {
	t.Helper()
	fakeToolsInstalled(t)
	saved := historyTool
	t.Cleanup(func() { historyTool = saved })
	historyTool = tool
}

// bundlesIn returns the bundles in dir.
func bundlesIn(t *testing.T, dir string) []string {
	t.Helper()
	bundles, err := filepath.Glob(filepath.Join(dir, "*.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	return bundles
}

// assertNoBundle fails if dir holds a bundle.
func assertNoBundle(t *testing.T, dir string) {
	t.Helper()
	if bundles := bundlesIn(t, dir); len(bundles) > 0 {
		t.Errorf("bundles left in %s: %v", dir, bundles)
	}
}

// assertUserOnly fails if others than the user may read path.
func assertUserOnly(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("%s has mode %o, want no access for group and others", path, perm)
	}
}

// sameFile reports whether a and b are the same file or folder.
func sameFile(t *testing.T, a, b string) bool {
	t.Helper()
	ia, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	ib, err := os.Stat(b)
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(ia, ib)
}

// chdir makes dir the current folder until the end of the test.
func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Errorf("back to %s: %v", wd, err)
		}
	})
}

func TestCleanWritesABackupBundleFirst(t *testing.T) {
	for _, tc := range []struct{ tool, program string }{
		{"filter-repo", "git-filter-repo"},
		{"filter-branch", "perl"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			repo := newTestRepo(t)
			needProgram(t, tc.program)
			runGit(t, repo, "tag", "-a", "-m", "release", "v1")

			res, err := New().Clean(repo, testSecrets, CleanOptions{
				Tool:      tc.tool,
				Source:    "both",
				FilePaths: listed(".env", "web/.env"),
				Force:     true,
			})
			if err != nil || !res.Success {
				t.Fatalf("Clean: %v %+v", err, res)
			}
			assertNotInHistory(t, repo, testSecrets...)

			bundle := res.BackupBundle
			if bundle == "" {
				t.Fatalf("no backup bundle: %+v", res)
			}
			// Next to the repository, in the folder that holds it.
			if !sameFile(t, filepath.Dir(bundle), filepath.Dir(repo)) {
				t.Errorf("the bundle %s is not next to the repository %s", bundle, repo)
			}
			if name := filepath.Base(bundle); !strings.HasPrefix(name, filepath.Base(repo)+"-before-clean-") || !strings.HasSuffix(name, ".bundle") {
				t.Errorf("bundle name %s", name)
			}
			assertUserOnly(t, bundle)
			runGit(t, repo, "bundle", "verify", bundle)
			for _, want := range []string{bundle, "git clone", "holds the secrets", "delete it once"} {
				if !strings.Contains(res.Message, want) {
					t.Errorf("message has no %q: %q", want, res.Message)
				}
			}

			// The bundle is the repository before the clean, secrets
			// included.
			restored := filepath.Join(t.TempDir(), "restored")
			runGit(t, filepath.Dir(restored), "clone", "-q", bundle, restored)
			history := runGit(t, restored, "log", "--all", "-p")
			for _, v := range testSecrets {
				if !strings.Contains(history, v) {
					t.Errorf("%q is not in the history of the bundle", v)
				}
			}
			if tags := runGit(t, restored, "tag"); tags != "v1\n" {
				t.Errorf("tags of the bundle = %q, want v1", tags)
			}
		})
	}
}

func TestCleanWritesTheBackupToTheTempFolderAsAFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix folder modes")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only folder")
	}
	repo := newTestRepo(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	// The folder that holds the repository is not writable.
	parent := filepath.Dir(repo)
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o755) })
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:   "filter-repo",
		Source: "history",
		Force:  true,
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if res.BackupBundle == "" || !sameFile(t, filepath.Dir(res.BackupBundle), tmp) {
		t.Errorf("BackupBundle = %q, want a bundle in %s", res.BackupBundle, tmp)
	}
	assertNoBundle(t, parent)
}

func TestCleanRefusesWhenItCannotWriteTheBackup(t *testing.T) {
	repo := newTestRepo(t)
	makeListedFilesDirty(t, repo)
	before := snapshot(t, repo)
	// A folder under a regular file cannot be created, not even by root.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("not a folder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		t.Error("the history tool ran without a backup")
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: dirtyListed,
		Force:     true,
		BackupDir: filepath.Join(file, "backups"),
	})
	assertRefused(t, repo, before, res, err, "backup")
	if res != nil && res.BackupBundle != "" {
		t.Errorf("BackupBundle = %q", res.BackupBundle)
	}
	if _, err := os.Lstat(setAsideDir(t, repo)); !os.IsNotExist(err) {
		t.Errorf("%s is there: %v", setAsideDir(t, repo), err)
	}
}

func TestCleanWithNoBackupWritesNoBundle(t *testing.T) {
	repo := newTestRepo(t)
	backups := t.TempDir()
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "history",
		Force:     true,
		NoBackup:  true,
		BackupDir: backups,
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if res.BackupBundle != "" || strings.Contains(res.Message, "git clone") {
		t.Errorf("a backup with NoBackup: %+v", res)
	}
	assertNoBundle(t, backups)
	assertNoBundle(t, filepath.Dir(repo))
}

func TestCleanDeletesTheBackupWhenNothingWasRewritten(t *testing.T) {
	repo := newTestRepo(t)
	backups := t.TempDir()
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		if bundles := bundlesIn(t, backups); len(bundles) != 1 {
			t.Errorf("the history tool runs with the bundles %v, want one", bundles)
		}
		return &CleanResult{Message: "fake-tool failed: exit status 1"}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "history",
		Force:     true,
		BackupDir: backups,
	})
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	if res.Success || res.BackupBundle != "" || strings.Contains(res.Message, "git clone") {
		t.Errorf("Clean: %+v", res)
	}
	assertNoBundle(t, backups)
}

func TestCleanKeepsTheBackupOfAPartlyRewrittenHistory(t *testing.T) {
	repo := newTestRepo(t)
	backups := t.TempDir()
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		writeFile(t, repoPath, ".env", "DB_PASSWORD=***REMOVED***\n")
		runGit(t, repoPath, "commit", "-q", "-a", "-m", "rewritten")
		return &CleanResult{Message: "fake-tool failed: exit status 1"}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "history",
		Force:     true,
		BackupDir: backups,
	})
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	if res.Success {
		t.Fatalf("Clean succeeded: %+v", res)
	}
	if bundles := bundlesIn(t, backups); len(bundles) != 1 || res.BackupBundle != bundles[0] {
		t.Fatalf("BackupBundle = %q, bundles %v", res.BackupBundle, bundles)
	}
	for _, want := range []string{"History was partly rewritten", res.BackupBundle, "git clone", "delete it once"} {
		if !strings.Contains(res.Message, want) {
			t.Errorf("message has no %q: %q", want, res.Message)
		}
	}
	runGit(t, repo, "bundle", "verify", res.BackupBundle)
}

func TestCleanRefusesARepositoryWithoutCommits(t *testing.T) {
	newTestRepo(t) // for its isolation from the git configuration
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	backups := t.TempDir()
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		t.Error("the history tool ran")
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "history",
		Force:     true,
		BackupDir: backups,
	})
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	for _, want := range []string{"Nothing was changed", "no commits"} {
		if !strings.Contains(res.Message, want) {
			t.Errorf("message has no %q: %q", want, res.Message)
		}
	}
	if res.Success {
		t.Errorf("Clean succeeded: %+v", res)
	}
	assertNoBundle(t, backups)
}

func TestBackupFolderIsOutsideEveryWorkTree(t *testing.T) {
	repo := newTestRepo(t)
	// A linked work tree inside the main one.
	linked := filepath.Join(repo, "worktrees", "linked")
	runGit(t, repo, "worktree", "add", "-q", linked)
	mirror := filepath.Join(t.TempDir(), "mirror.git")
	runGit(t, repo, "clone", "-q", "--mirror", "--no-local", repo, mirror)

	for _, tc := range []struct {
		path     string
		bare     bool
		dir      string
		repoName string
	}{
		{repo, false, filepath.Dir(repo), filepath.Base(repo)},
		{linked, false, filepath.Dir(repo), filepath.Base(repo)},
		{mirror, true, filepath.Dir(mirror), "mirror"},
	} {
		dir, name, err := defaultBackupDir(tc.path, tc.bare)
		if err != nil {
			t.Errorf("defaultBackupDir(%s): %v", tc.path, err)
			continue
		}
		if !sameFile(t, dir, tc.dir) || name != tc.repoName {
			t.Errorf("defaultBackupDir(%s) = %s, %s; want %s, %s", tc.path, dir, name, tc.dir, tc.repoName)
		}
	}

	// The TUI's default repository path.
	chdir(t, repo)
	dir, name, err := defaultBackupDir(".", false)
	if err != nil {
		t.Fatalf("defaultBackupDir(.): %v", err)
	}
	if !filepath.IsAbs(dir) || !sameFile(t, dir, filepath.Dir(repo)) || name != filepath.Base(repo) {
		t.Errorf("defaultBackupDir(.) = %s, %s; want %s, %s", dir, name, filepath.Dir(repo), filepath.Base(repo))
	}
}

// assertNotInside fails if path is dir or is inside it, once the symlinks of
// both are resolved (the temp folder of macOS is behind one).
func assertNotInside(t *testing.T, path, dir string) {
	t.Helper()
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if real := filepath.Join(realParent, filepath.Base(path)); within(real, realDir) {
		t.Errorf("the bundle %s is inside %s", real, realDir)
	}
}

// cleanHistoryWithBackup runs a Clean of the history of repo with a fake
// history tool that succeeds, and returns the path of its backup bundle.
func cleanHistoryWithBackup(t *testing.T, repo string) string {
	t.Helper()
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		return &CleanResult{Success: true}, nil
	})
	res, err := New().Clean(repo, testSecrets, CleanOptions{Tool: "filter-repo", Source: "history", Force: true})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if res.BackupBundle == "" {
		t.Fatalf("no backup bundle: %+v", res)
	}
	return res.BackupBundle
}

func TestBackupOfASubmoduleIsNotInItsSuperproject(t *testing.T) {
	sub := newTestRepo(t)
	super := newTestRepo(t)
	runGit(t, super, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "libs/sub")
	runGit(t, super, "commit", "-q", "-m", "add the submodule")
	if got := runGit(t, super, "status", "--porcelain", "--untracked-files=all"); got != "" {
		t.Fatalf("the superproject is not clean before the clean:\n%s", got)
	}

	bundle := cleanHistoryWithBackup(t, filepath.Join(super, "libs", "sub"))

	// Next to the superproject, not in its work tree, where git add -A would
	// commit it.
	assertNotInside(t, bundle, super)
	if !sameFile(t, filepath.Dir(bundle), filepath.Dir(super)) {
		t.Errorf("the bundle %s is not next to the superproject %s", bundle, super)
	}
	if got := runGit(t, super, "status", "--porcelain", "--untracked-files=all"); got != "" {
		t.Errorf("git status of the superproject after the clean:\n%s", got)
	}
}

func TestBackupOfAWorkTreeInABareRepositoryIsNotInsideIt(t *testing.T) {
	repo := newTestRepo(t)
	bare := filepath.Join(t.TempDir(), "proj.git")
	runGit(t, repo, "clone", "-q", "--bare", "--no-local", repo, bare)
	// A work tree inside the bare repository, a common layout.
	wt := filepath.Join(bare, "main-wt")
	runGit(t, bare, "worktree", "add", "-q", wt)

	bundle := cleanHistoryWithBackup(t, wt)

	assertNotInside(t, bundle, bare)
	if !sameFile(t, filepath.Dir(bundle), filepath.Dir(bare)) {
		t.Errorf("the bundle %s is not next to the bare repository %s", bundle, bare)
	}
}

func TestBackupOfAWorkTreeInTheMainOneWithASeparateGitDirIsNotInsideIt(t *testing.T) {
	repo := newTestRepo(t)
	root := t.TempDir()
	work := filepath.Join(root, "work", "app")
	if err := os.MkdirAll(filepath.Join(root, "store"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "clone", "-q", "--no-local", "--separate-git-dir", filepath.Join(root, "store", "app.git"), repo, work)
	linked := filepath.Join(work, ".claude", "worktrees", "x")
	runGit(t, work, "worktree", "add", "-q", linked)

	// The linked work tree itself shows as untracked in the main one.
	statusBefore := runGit(t, work, "status", "--porcelain", "--untracked-files=all")

	bundle := cleanHistoryWithBackup(t, linked)

	// The git directory is not named .git: the main work tree is what git
	// finds above the linked one.
	assertNotInside(t, bundle, work)
	if !sameFile(t, filepath.Dir(bundle), filepath.Dir(work)) {
		t.Errorf("the bundle %s is not next to the main work tree %s", bundle, work)
	}
	if got := runGit(t, work, "status", "--porcelain", "--untracked-files=all"); got != statusBefore {
		t.Errorf("git status of the main work tree changed:\nbefore:\n%s\nafter:\n%s", statusBefore, got)
	}
}

func TestCleanRefusesWhenNoBackupFolderIsOutsideTheRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix folder modes")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only folder")
	}
	repo := newTestRepo(t)
	// The temp folder is in the work tree, and the folder that holds the
	// repository is not writable: the bundle would be in the repository.
	tmp := filepath.Join(repo, "tmp")
	if err := os.Mkdir(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	parent := filepath.Dir(repo)
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o755) })
	before := snapshot(t, repo)
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		t.Error("the history tool ran without a backup")
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:   "filter-repo",
		Source: "history",
		Force:  true,
	})
	assertRefused(t, repo, before, res, err, "backup", "inside the git repository")
	if res != nil && res.BackupBundle != "" {
		t.Errorf("BackupBundle = %q", res.BackupBundle)
	}
	assertNoBundle(t, tmp)
	assertNoBundle(t, parent)
}

func TestCleanRefusesABackupFolderInsideTheRepository(t *testing.T) {
	repo := newTestRepo(t)
	inside := filepath.Join(repo, "backups")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, repo)
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		t.Error("the history tool ran without a backup")
		return &CleanResult{Success: true}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "history",
		Force:     true,
		BackupDir: inside,
	})
	assertRefused(t, repo, before, res, err, "backup", "inside the git repository")
	assertNoBundle(t, inside)
}

func TestCleanBacksUpAHeadWithoutRefs(t *testing.T) {
	repo := newTestRepo(t)
	branch := strings.TrimSpace(runGit(t, repo, "symbolic-ref", "--short", "HEAD"))
	// The only commits are on a detached HEAD: no ref points to them.
	runGit(t, repo, "checkout", "-q", "--detach")
	runGit(t, repo, "branch", "-q", "-D", branch)
	if refs := runGit(t, repo, "for-each-ref"); refs != "" {
		t.Fatalf("refs left: %s", refs)
	}

	bundle := cleanHistoryWithBackup(t, repo)

	runGit(t, repo, "bundle", "verify", bundle)
	restored := filepath.Join(t.TempDir(), "restored")
	runGit(t, filepath.Dir(restored), "clone", "-q", bundle, restored)
	history := runGit(t, restored, "log", "--all", "-p")
	for _, v := range testSecrets {
		if !strings.Contains(history, v) {
			t.Errorf("%q is not in the history of the bundle", v)
		}
	}
}

func TestCleanRefusesAShallowClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file:// URL of a Unix path")
	}
	src := newTestRepo(t)
	for _, bare := range []bool{false, true} {
		name := "work tree"
		args := []string{"clone", "-q", "--depth", "1"}
		if bare {
			name = "bare"
			args = append(args, "--bare")
		}
		t.Run(name, func(t *testing.T) {
			shallow := filepath.Join(t.TempDir(), "shallow")
			// A file:// URL: a local path would ignore --depth.
			runGit(t, filepath.Dir(shallow), append(args, "file://"+filepath.ToSlash(src), shallow)...)
			if got := strings.TrimSpace(runGit(t, shallow, "rev-parse", "--is-shallow-repository")); got != "true" {
				t.Fatalf("the clone is not shallow: %q", got)
			}
			// snapshot needs a work tree: for the bare clone, its refs.
			state := func() string {
				if bare {
					return runGit(t, shallow, "for-each-ref", "--format=%(refname) %(objectname)")
				}
				return snapshot(t, shallow)
			}
			before := state()
			backups := t.TempDir()
			fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
				t.Error("the history tool ran on a shallow clone")
				return &CleanResult{Success: true}, nil
			})

			res, err := New().Clean(shallow, testSecrets, CleanOptions{
				Tool:      "filter-repo",
				Source:    "history",
				Force:     true,
				BackupDir: backups,
			})
			if err != nil {
				t.Fatalf("Clean: %v", err)
			}
			for _, want := range []string{"Nothing was changed", "shallow clone", "git fetch --unshallow"} {
				if !strings.Contains(res.Message, want) {
					t.Errorf("message has no %q: %q", want, res.Message)
				}
			}
			if res.Success || res.BackupBundle != "" {
				t.Errorf("Clean: %+v", res)
			}
			assertNoBundle(t, backups)
			assertNoBundle(t, filepath.Dir(shallow))
			if after := state(); after != before {
				t.Errorf("Clean changed the repository:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if got := strings.TrimSpace(runGit(t, shallow, "rev-parse", "--is-shallow-repository")); got != "true" {
				t.Errorf("the clone is no longer shallow: %q", got)
			}
		})
	}
}

func TestCleanRefusesAToolThatCannotRunBeforeAnythingIsWritten(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts as fake programs")
	}
	repo := newTestRepo(t)
	makeListedFilesDirty(t, repo)
	before := snapshot(t, repo)
	backups := t.TempDir()
	// A bfg that does not run, and no bfg.jar: BFG cannot run.
	chdir(t, t.TempDir())
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "bfg"), []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	saved := historyTool
	t.Cleanup(func() { historyTool = saved })
	historyTool = func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		t.Error("the history tool ran")
		return &CleanResult{Success: true}, nil
	}

	// Source both keeps the uncommitted changes of the listed files: they
	// would be set aside.
	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "bfg",
		Source:    "both",
		FilePaths: dirtyListed,
		Force:     true,
		BackupDir: backups,
	})
	assertRefused(t, repo, before, res, err, "BFG was not found", "choose another history tool")
	// No bundle was written, nor changes set aside, only to be undone.
	assertNoBundle(t, backups)
	if _, err := os.Lstat(setAsideDir(t, repo)); !os.IsNotExist(err) {
		t.Errorf("%s is there: %v", setAsideDir(t, repo), err)
	}
}

func TestBackupAdviceQuotesAPathWithSpaces(t *testing.T) {
	const name = "app-before-clean-20240115-103000.bundle"
	for _, tc := range []struct{ dir, unix, windows string }{
		// Nothing to quote.
		{"/work", "/work/" + name, "/work/" + name},
		{"/my repos", "'/my repos/" + name + "'", `"/my repos/` + name + `"`},
		// The apostrophe ends the single quotes, and comes back inside
		// double quotes.
		{"/u/it's", `'/u/it'\''s/` + name + `'`, `"/u/it's/` + name + `"`},
		{"/u/$HOME (x)", "'/u/$HOME (x)/" + name + "'", `"/u/$HOME (x)/` + name + `"`},
	} {
		bundle := tc.dir + "/" + name
		arg := tc.unix
		if runtime.GOOS == "windows" {
			arg = tc.windows
		}
		want := []string{
			"Backup of the repository before the clean: " + bundle,
			"To restore it: git clone " + arg + " <new folder>",
			"It still holds the secrets: delete it once you have checked the clean.",
		}
		if got := strings.Split(BackupAdvice(bundle), "\n"); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("BackupAdvice(%q):\n%s\nwant:\n%s", bundle, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func TestBFGCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts as fake programs")
	}
	// Only bfg.jar, in the current folder: java -jar with its absolute
	// path, since BFG runs in the repository's folder.
	dir := t.TempDir()
	jar := filepath.Join(dir, "bfg.jar")
	if err := os.WriteFile(jar, []byte("not a real jar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)
	fakePrograms(t, 0, "java")
	name, args, problem := bfgCommand()
	if problem != "" || name != "java" || len(args) != 2 || args[0] != "-jar" || !filepath.IsAbs(args[1]) || !sameFile(t, args[1], jar) {
		t.Errorf("bfgCommand() = %q, %q, %q; want java -jar %s", name, args, problem, jar)
	}
	if !HasBFG() {
		t.Error("HasBFG is false with java and bfg.jar")
	}

	// bfg.jar is there, but java does not run: the problem is java, not a
	// missing jar.
	fakePrograms(t, 1, "java")
	if name, args, problem := bfgCommand(); problem == "" {
		t.Errorf("bfgCommand() = %q, %q with a java that fails", name, args)
	} else if !strings.Contains(problem, "java") || strings.Contains(problem, "was not found") {
		t.Errorf("the problem with a java that fails is %q, want one about java", problem)
	}
	if HasBFG() {
		t.Error("HasBFG is true with bfg.jar but a java that fails")
	}

	// Without bfg.jar: no BFG, and the message says which folder to put it
	// in.
	chdir(t, t.TempDir())
	if name, args, problem := bfgCommand(); problem == "" {
		t.Errorf("bfgCommand() = %q, %q without bfg nor bfg.jar", name, args)
	} else if want := "put bfg.jar in "; !strings.Contains(problem, want) || !strings.Contains(problem, "the folder gitsecret was started from") {
		t.Errorf("the problem without bfg.jar is %q, want it to say where to put it", problem)
	}

	// The bfg command comes first.
	chdir(t, dir)
	fakePrograms(t, 0, "bfg", "java")
	if name, args, problem := bfgCommand(); problem != "" || name != "bfg" || len(args) != 0 {
		t.Errorf("bfgCommand() = %q, %q, %q; want bfg", name, args, problem)
	}
}

func TestCleanRunsTheBFGJarWithJava(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts as fake programs")
	}
	repo := newTestRepo(t)
	mirror := filepath.Join(t.TempDir(), "mirror.git")
	runGit(t, repo, "clone", "-q", "--mirror", "--no-local", repo, mirror)
	jarDir := t.TempDir()
	jar := filepath.Join(jarDir, "bfg.jar")
	if err := os.WriteFile(jar, []byte("not a real jar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chdir(t, jarDir)

	// A bfg that does not run (one may be installed), and a java that
	// writes down its arguments, then changes a ref of the repository
	// given last, as a real BFG run does.
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "java-args")
	scripts := map[string]string{
		"bfg": "#!/bin/sh\nexit 1\n",
		"java": `#!/bin/sh
[ "$3" = --version ] && exit 0
printf '%s\n' "$@" > "$JAVA_ARGS"
for a; do repo=$a; done
exec git -C "$repo" update-ref refs/heads/rewritten HEAD
`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("JAVA_ARGS", argsFile)

	res, err := New().Clean(mirror, testSecrets, CleanOptions{
		Tool:      "bfg",
		Source:    "history",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
		NoBackup:  true,
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("java did not run: %v", err)
	}
	args := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(args) < 3 || args[0] != "-jar" || !sameFile(t, args[1], jar) || args[2] != "--no-blob-protection" {
		t.Errorf("java ran with %q, want -jar %s --no-blob-protection ...", args, jar)
	}
	if _, err := gitOutput(mirror, "rev-parse", "-q", "--verify", "refs/heads/rewritten"); err != nil {
		t.Errorf("the fake BFG did not run: %v", err)
	}
}
