package cleaner

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeHistoryTool runs tool instead of the history tools until the end of
// the test.
func fakeHistoryTool(t *testing.T, tool func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error)) {
	t.Helper()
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
			for _, want := range []string{bundle, "git clone", "holds the secrets"} {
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
	for _, want := range []string{"History was partly rewritten", res.BackupBundle, "git clone"} {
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

func TestBackupAdviceQuotesAPathWithSpaces(t *testing.T) {
	got := BackupAdvice("/my repos/app-before-clean-20240115-103000.bundle")
	if want := `git clone "/my repos/app-before-clean-20240115-103000.bundle" <new folder>`; !strings.Contains(got, want) {
		t.Errorf("BackupAdvice has no %s:\n%s", want, got)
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
	name, args, ok := bfgCommand()
	if !ok || name != "java" || len(args) != 2 || args[0] != "-jar" || !filepath.IsAbs(args[1]) || !sameFile(t, args[1], jar) {
		t.Errorf("bfgCommand() = %q, %q, %v; want java -jar %s", name, args, ok, jar)
	}
	if !HasBFG() {
		t.Error("HasBFG is false with java and bfg.jar")
	}

	// Without bfg.jar: no BFG.
	chdir(t, t.TempDir())
	if name, args, ok := bfgCommand(); ok {
		t.Errorf("bfgCommand() = %q, %q without bfg nor bfg.jar", name, args)
	}

	// The bfg command comes first.
	chdir(t, dir)
	fakePrograms(t, 0, "bfg", "java")
	if name, args, ok := bfgCommand(); !ok || name != "bfg" || len(args) != 0 {
		t.Errorf("bfgCommand() = %q, %q, %v; want bfg", name, args, ok)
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
