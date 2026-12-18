package scanner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Drilmo/git-secret-scanner/internal/config"
)

// gitLocalEnvVars are the variables that point git at a repository (git
// rev-parse --local-env-vars; same list as _GIT_LOCAL_ENV_VARS in
// python/tests/test_scanner.py). A git hook exports some of them (GIT_DIR,
// GIT_WORK_TREE, GIT_INDEX_FILE...): inherited, they would send the tests' git
// calls, and the scanner's own git calls, to the hook's repository instead of
// the temp one. Receive hooks (pre-receive, update) also set
// GIT_QUARANTINE_PATH, under which git refuses to update any ref.
var gitLocalEnvVars = []string{
	"GIT_QUARANTINE_PATH",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES",
	"GIT_CONFIG",
	"GIT_CONFIG_PARAMETERS",
	"GIT_CONFIG_COUNT",
	"GIT_OBJECT_DIRECTORY",
	"GIT_DIR",
	"GIT_WORK_TREE",
	"GIT_IMPLICIT_WORK_TREE",
	"GIT_GRAFT_FILE",
	"GIT_INDEX_FILE",
	"GIT_NO_REPLACE_OBJECTS",
	"GIT_REPLACE_REF_BASE",
	"GIT_PREFIX",
	"GIT_SHALLOW_FILE",
	"GIT_COMMON_DIR",
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// initTestRepo returns an empty git repository in a temp dir, isolated from
// the user's and the system git configuration, and from the variables that
// point git at another repository (gitLocalEnvVars).
func initTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// git reads the global ignore file $XDG_CONFIG_HOME/git/ignore (else
	// ~/.config/git/ignore) even with GIT_CONFIG_GLOBAL=/dev/null.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, k := range gitLocalEnvVars {
		if _, ok := os.LookupEnv(k); ok {
			// t.Setenv registers the restore of the original value; the
			// Unsetenv then removes the variable for the rest of the test.
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}

	repo := t.TempDir()
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "config", "user.name", "Test")
	gitRun(t, repo, "config", "user.email", "test@example.com")
	gitRun(t, repo, "config", "commit.gpgsign", "false")
	return repo
}

// commitFiles writes files (name -> content) in repo, with their directories,
// and commits them all.
func commitFiles(t *testing.T, repo string, files map[string]string, message string) {
	t.Helper()
	args := []string{"add", "-f", "--"}
	for name, content := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, name)
	}
	gitRun(t, repo, args...)
	gitRun(t, repo, "commit", "-q", "-m", message)
}

// mustScan runs a Full scan of repo.
func mustScan(t *testing.T, s *Scanner, repo string) *ScanResult {
	t.Helper()
	res, err := s.Scan(repo, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// scanStreamEntries runs ScanStream on repo and returns its JSONL entries.
func scanStreamEntries(t *testing.T, s *Scanner, repo string) []StreamEntry {
	t.Helper()
	out := filepath.Join(t.TempDir(), "scan.jsonl")
	if _, err := s.ScanStream(repo, out, ScanOptions{}); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	return readStreamEntries(t, out)
}

// readStreamEntries parses the JSONL file written by ScanStream.
func readStreamEntries(t *testing.T, out string) []StreamEntry {
	t.Helper()
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var entries []StreamEntry
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e StreamEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad JSONL line %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	return entries
}

// findSecret returns the secret of res for file and key, or nil.
func findSecret(res *ScanResult, file, key string) *Secret {
	for i := range res.Secrets {
		if res.Secrets[i].File == file && res.Secrets[i].Key == key {
			return &res.Secrets[i]
		}
	}
	return nil
}

// hasValue reports whether sec is not nil and has value in its history.
func hasValue(sec *Secret, value string) bool {
	if sec == nil {
		return false
	}
	for _, h := range sec.History {
		if h.Value == value {
			return true
		}
	}
	return false
}

// hasEntry reports whether entries hold file, key and value.
func hasEntry(entries []StreamEntry, file, key, value string) bool {
	for _, e := range entries {
		if e.File == file && e.Key == key && e.Value == value {
			return true
		}
	}
	return false
}

func TestScanFindsUppercaseKeysInHistory(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=Sup3rS3cret!\nAPI_KEY=abcd1234efgh\n"}, "add env")

	s := New(config.DefaultConfig())
	want := map[string]string{"DB_PASSWORD": "Sup3rS3cret!", "API_KEY": "abcd1234efgh"}

	res := mustScan(t, s, repo)
	entries := scanStreamEntries(t, s, repo)
	for key, val := range want {
		if !hasValue(findSecret(res, ".env", key), val) {
			t.Errorf("Scan: secret %s=%s not found; got %d secrets: %+v", key, val, len(res.Secrets), res.Secrets)
		}
		if !hasEntry(entries, ".env", key, val) {
			t.Errorf("ScanStream: secret %s=%s not found; got entries: %+v", key, val, entries)
		}
	}
}

func TestPickaxeArgs(t *testing.T) {
	s := New(config.DefaultConfig())
	if got, want := s.pickaxeArgs("password"), []string{"-Gpassword", "-i"}; !reflect.DeepEqual(got, want) {
		t.Errorf("case-insensitive: got %v, want %v", got, want)
	}
	if got, want := s.pickaxeArgs("api.key"), []string{`-Gapi\.key`, "-i"}; !reflect.DeepEqual(got, want) {
		t.Errorf("escaped: got %v, want %v", got, want)
	}

	cfg2 := config.DefaultConfig()
	cfg2.Settings.CaseSensitive = true
	if got, want := New(cfg2).pickaxeArgs("password"), []string{"-Gpassword"}; !reflect.DeepEqual(got, want) {
		t.Errorf("case-sensitive: got %v, want %v", got, want)
	}
}

func TestEscapeERE(t *testing.T) {
	cases := []struct{ in, want string }{
		{"password", "password"},
		{"api-key", "api-key"},
		{"api.key", `api\.key`},
		{`a\b`, `a\\b`},
		{"x.[()*+?{|^$y", `x\.\[\(\)\*\+\?\{\|\^\$y`},
		{"a]b}c", "a]b}c"},
		{"cl\u00e9<>_/#&~ ", "cl\u00e9<>_/#&~ "},
		{"", ""},
	}
	for _, c := range cases {
		if got := escapeERE(c.in); got != c.want {
			t.Errorf("escapeERE(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestGitLogArgs(t *testing.T) {
	cfg := config.DefaultConfig()
	got := New(cfg).gitLogArgs("api.key", "--all", streamLogFormat)
	want := []string{"-c", "core.quotePath=false", "log", "--all", `-Gapi\.key`, "-i", streamLogFormat, "-p",
		"--no-color", "--root", "--src-prefix=a/", "--dst-prefix=b/", "--"}
	for _, ext := range cfg.ExcludeBinaryExtensions {
		want = append(want, ":!*"+ext)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	cfg2 := config.DefaultConfig()
	cfg2.ExcludeBinaryExtensions = nil
	got = New(cfg2).gitLogArgs("password", "main", fullLogFormat)
	want = []string{"-c", "core.quotePath=false", "log", "main", "-Gpassword", "-i", fullLogFormat, "-p",
		"--no-color", "--root", "--src-prefix=a/", "--dst-prefix=b/"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("no exclusions: got %v, want %v", got, want)
	}
}

// lastEnv returns the last "name=value" entry of env for name, or "": exec
// uses the last value of a duplicated variable.
func lastEnv(env []string, name string) string {
	last := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, name+"=") {
			last = kv
		}
	}
	return last
}

func TestGitLogCommandForcesCLocale(t *testing.T) {
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("GITSECRET_KEPT", "1")
	s := New(config.DefaultConfig())
	cmd := s.gitLogCommand("/repo", "password", "--all", fullLogFormat)
	if cmd.Dir != "/repo" {
		t.Errorf("Dir = %q, want /repo", cmd.Dir)
	}
	if got, want := cmd.Args[1:], s.gitLogArgs("password", "--all", fullLogFormat); !reflect.DeepEqual(got, want) {
		t.Errorf("args: got %v, want %v", got, want)
	}
	if got := lastEnv(cmd.Env, "LC_ALL"); got != "LC_ALL=C" {
		t.Errorf("LC_ALL: got %q, want LC_ALL=C", got)
	}
	// The rest of the environment (PATH, HOME, GIT_*...) is kept.
	if got := lastEnv(cmd.Env, "GITSECRET_KEPT"); got != "GITSECRET_KEPT=1" {
		t.Errorf("GITSECRET_KEPT: got %q, want GITSECRET_KEPT=1", got)
	}

	// A non-ASCII keyword with -i keeps the user's locale: the C locale would
	// fold ASCII letters only, where git -S -i also folded é/É.
	cmd = s.gitLogCommand("/repo", "cl\u00e9", "--all", fullLogFormat)
	if got := lastEnv(cmd.Env, "LC_ALL"); got != "LC_ALL=en_US.UTF-8" {
		t.Errorf("non-ASCII keyword, case-insensitive: LC_ALL = %q, want the inherited LC_ALL=en_US.UTF-8", got)
	}
	if got := lastEnv(cmd.Env, "GITSECRET_KEPT"); got != "GITSECRET_KEPT=1" {
		t.Errorf("non-ASCII keyword: GITSECRET_KEPT: got %q, want GITSECRET_KEPT=1", got)
	}

	// Case-sensitive, the locale cannot change what matches: forced again.
	cfg := config.DefaultConfig()
	cfg.Settings.CaseSensitive = true
	cmd = New(cfg).gitLogCommand("/repo", "cl\u00e9", "--all", fullLogFormat)
	if got := lastEnv(cmd.Env, "LC_ALL"); got != "LC_ALL=C" {
		t.Errorf("non-ASCII keyword, case-sensitive: LC_ALL = %q, want LC_ALL=C", got)
	}
}

func TestIsASCII(t *testing.T) {
	for in, want := range map[string]bool{"": true, "password": true, "api.key": true, "cl\u00e9": false, "\u00e9": false, "a\xffb": false} {
		if got := isASCII(in); got != want {
			t.Errorf("isASCII(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestEmptyKeywordFindsNothing: with an empty keyword, -G would take the
// next argument ("-i") as its pattern and list the commits that add a "-i".
// The "+" line filter accepts every line for an empty keyword, so the
// DB_PASSWORD line of that commit would be reported.
func TestEmptyKeywordFindsNothing(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=ab-icd1234\n"}, "add env")
	s := New(config.DefaultConfig())

	var mu sync.Mutex
	index := make(map[string]*secretData)
	if got := s.searchKeyword(repo, "", "--all", index, &mu); got != 0 || len(index) != 0 {
		t.Errorf("searchKeyword: got %d findings, index %v; want none", got, index)
	}

	out := filepath.Join(t.TempDir(), "scan.jsonl")
	file, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if got := s.streamKeyword(repo, "", "--all", file, make(map[string]bool)); got != 0 {
		t.Errorf("streamKeyword: got %d findings, want 0", got)
	}
	if entries := readStreamEntries(t, out); len(entries) != 0 {
		t.Errorf("streamKeyword: entries %+v, want none", entries)
	}
}

// TestScanFindsRotatedValue: the second commit only changes the value, so
// "password" and "secret" occur once before and once after it. git log -S
// never listed it and New2Secret! was lost; -G lists it.
func TestScanFindsRotatedValue(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=Old1Secret!\n"}, "add env")
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=New2Secret!\n"}, "rotate password")
	values := []string{"Old1Secret!", "New2Secret!"}
	s := New(config.DefaultConfig())

	res := mustScan(t, s, repo)
	sec := findSecret(res, ".env", "DB_PASSWORD")
	if sec == nil {
		t.Fatalf("Scan: DB_PASSWORD not found; secrets: %+v", res.Secrets)
	}
	for _, v := range values {
		if !hasValue(sec, v) {
			t.Errorf("Scan: value %s not found; history: %+v", v, sec.History)
		}
	}
	if sec.ChangeCount != 2 {
		t.Errorf("Scan: ChangeCount = %d, want 2", sec.ChangeCount)
	}

	entries := scanStreamEntries(t, s, repo)
	for _, v := range values {
		if !hasEntry(entries, ".env", "DB_PASSWORD", v) {
			t.Errorf("ScanStream: value %s not found; entries: %+v", v, entries)
		}
	}
}

// TestDottedKeywordIsLiteral: the "." of the keyword api.key is not "any
// character". The "+" line filter already drops apiXkey=... from the
// results, so only the git command shows the difference: unescaped, git
// -G would also list the apiXkey commit.
func TestDottedKeywordIsLiteral(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{"other.env": "apiXkey=Zzz1value1234\n"}, "commit 1")
	commitFiles(t, repo, map[string]string{".env": "api.key=Zzz2value5678\n"}, "commit 2")

	cfg := config.DefaultConfig()
	cfg.Keywords = []config.KeywordGroup{{Name: "dotted", Patterns: []string{"api.key"}}}
	s := New(cfg)

	out, err := s.gitLogCommand(repo, "api.key", "--all", streamLogFormat).Output()
	if err != nil {
		t.Fatalf("git log: %v", err)
	}
	if !strings.Contains(string(out), "+api.key=Zzz2value5678") {
		t.Errorf("git log misses the api.key line:\n%s", out)
	}
	if strings.Contains(string(out), "apiXkey") {
		t.Errorf("git log lists the apiXkey line:\n%s", out)
	}

	res := mustScan(t, s, repo)
	if !hasValue(findSecret(res, ".env", "api.key"), "Zzz2value5678") {
		t.Errorf("Scan: api.key not found; secrets: %+v", res.Secrets)
	}
	if sec := findSecret(res, "other.env", "apiXkey"); sec != nil {
		t.Errorf("Scan: apiXkey reported: %+v", sec)
	}

	entries := scanStreamEntries(t, s, repo)
	if !hasEntry(entries, ".env", "api.key", "Zzz2value5678") {
		t.Errorf("ScanStream: api.key not found; entries: %+v", entries)
	}
	for _, e := range entries {
		if e.Key == "apiXkey" {
			t.Errorf("ScanStream: apiXkey reported: %+v", e)
		}
	}
}

// TestEscapedKeywordsMatchLiterally runs the scanner's own git command for a
// keyword holding each regex special character (and "]", "}", "-", left
// unescaped): each must list only the file that holds it literally. This
// checks escapeERE against the platform's regex library.
func TestEscapedKeywordsMatchLiterally(t *testing.T) {
	repo := initTestRepo(t)
	specials := []string{`\`, ".", "[", "]", "(", ")", "*", "+", "?", "{", "}", "|", "^", "$", "-"}
	files := make(map[string]string, len(specials))
	for i, c := range specials {
		files[fmt.Sprintf("s%02d.env", i)] = "tok" + c + "x=value\n"
	}
	commitFiles(t, repo, files, "special characters")

	s := New(config.DefaultConfig())
	for i, c := range specials {
		keyword := "tok" + c + "x"
		out, err := s.gitLogCommand(repo, keyword, "--all", streamLogFormat).Output()
		if err != nil {
			t.Errorf("keyword %q: git log: %v", keyword, err)
			continue
		}
		var got []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "diff --git ") {
				got = append(got, line)
			}
		}
		name := fmt.Sprintf("s%02d.env", i)
		if want := []string{"diff --git a/" + name + " b/" + name}; !reflect.DeepEqual(got, want) {
			t.Errorf("keyword %q: got %q, want %q", keyword, got, want)
		}
	}
}

// TestScanReportsNonASCIIPathUnquoted: by default git C-quotes a non-ASCII
// path ("b/\303\251.env"), which the " b/" parsers missed.
func TestScanReportsNonASCIIPathUnquoted(t *testing.T) {
	repo := initTestRepo(t)
	const name = "\u00e9.env" // é.env, NFC
	commitFiles(t, repo, map[string]string{name: "DB_PASSWORD=Sup3rS3cret!\n"}, "add accented env")
	s := New(config.DefaultConfig())

	res := mustScan(t, s, repo)
	if !hasValue(findSecret(res, name, "DB_PASSWORD"), "Sup3rS3cret!") {
		t.Errorf("Scan: %s DB_PASSWORD not found; secrets: %+v", name, res.Secrets)
	}
	entries := scanStreamEntries(t, s, repo)
	if !hasEntry(entries, name, "DB_PASSWORD", "Sup3rS3cret!") {
		t.Errorf("ScanStream: %s DB_PASSWORD not found; entries: %+v", name, entries)
	}
}

// TestScanFindsKeywordAfterNonUTF8Byte: under a UTF-8 locale, git -G on
// macOS skips a changed line holding a non-UTF-8 byte before the keyword;
// the scanner runs git with LC_ALL=C. Where en_US.UTF-8 is missing, or
// where the regex library does not stop at the byte (glibc), the test
// passes without the fix.
func TestScanFindsKeywordAfterNonUTF8Byte(t *testing.T) {
	t.Setenv("LC_ALL", "en_US.UTF-8")
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{".env": "NOTE=caf\xe9 password Latin1Value\n"}, "add latin-1 line")
	s := New(config.DefaultConfig())

	res := mustScan(t, s, repo)
	sec := findSecret(res, ".env", "NOTE")
	if sec == nil || len(sec.History) != 1 || !strings.HasSuffix(sec.History[0].Value, "Latin1Value") {
		t.Errorf("Scan: NOTE not found; secrets: %+v", res.Secrets)
	}

	found := false
	for _, e := range scanStreamEntries(t, s, repo) {
		if e.File == ".env" && e.Key == "NOTE" && strings.HasSuffix(e.Value, "Latin1Value") {
			found = true
		}
	}
	if !found {
		t.Errorf("ScanStream: NOTE not found")
	}
}

// TestScanIgnoresUserDiffConfig: color.ui=always wraps the "diff --git" and
// "+" lines in escape sequences, diff.noprefix=true drops the "b/" the
// parsers split the path on, and log.showRoot=false hides the diff of the
// root commit (the only commit of the repository here, so the secret added
// in it is found by neither scan without --root). The scan pins the layout
// with --no-color, --root and --src-prefix/--dst-prefix, whatever the
// repository's or the user's config.
func TestScanIgnoresUserDiffConfig(t *testing.T) {
	cases := []struct {
		name     string
		settings [][2]string
	}{
		{"color", [][2]string{{"color.ui", "always"}}},
		{"noprefix", [][2]string{{"diff.noprefix", "true"}}},
		{"showRoot", [][2]string{{"log.showRoot", "false"}}},
		{"all", [][2]string{{"color.ui", "always"}, {"diff.noprefix", "true"}, {"log.showRoot", "false"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := initTestRepo(t)
			commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=Sup3rS3cret!\n"}, "add env")
			for _, kv := range c.settings {
				gitRun(t, repo, "config", kv[0], kv[1])
			}
			s := New(config.DefaultConfig())

			res := mustScan(t, s, repo)
			if !hasValue(findSecret(res, ".env", "DB_PASSWORD"), "Sup3rS3cret!") {
				t.Errorf("Scan: DB_PASSWORD not found; secrets: %+v", res.Secrets)
			}
			entries := scanStreamEntries(t, s, repo)
			if !hasEntry(entries, ".env", "DB_PASSWORD", "Sup3rS3cret!") {
				t.Errorf("ScanStream: DB_PASSWORD not found; entries: %+v", entries)
			}
		})
	}
}

// TestScanSkipsLongDiffLines: a diff line over 1 MiB (a minified bundle, a
// source map) that holds a keyword and is edited in later commits is listed
// by -G. It must neither hang the scan (git blocked on a pipe nobody reads)
// nor hide what git prints after it: the findings of older commits and of the
// files that sort after it in the same commit.
//
// The config holds the "password" keyword only, and no value holds another
// keyword: with the default config, the "secret" keyword (the older value was
// "Old1Secret!") has its own git run whose output does not list bundle.js, so
// the older-commit check passed even without the fix, and the many git runs
// made the test slow. Here every check below depends on the long line being
// skipped, and there is a single git run per scan.
func TestScanSkipsLongDiffLines(t *testing.T) {
	repo := initTestRepo(t)
	long := "var password='x';" + strings.Repeat("a", 1100*1024)
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=Old1Value7x\n", "bundle.js": long + "1\n"}, "c1")
	commitFiles(t, repo, map[string]string{"bundle.js": long + "2\n"}, "c2")
	commitFiles(t, repo, map[string]string{"bundle.js": long + "3\n", "z.env": "NEXT_PASSWORD=AfterLong9x\n"}, "c3")
	cfg := config.DefaultConfig()
	cfg.Keywords = []config.KeywordGroup{{Name: "password", Patterns: []string{"password"}}}
	s := New(cfg)
	out := filepath.Join(t.TempDir(), "scan.jsonl")

	// The scans run in a goroutine, without t, so that a regression fails
	// after the deadline instead of hanging the whole test run.
	type outcome struct {
		res *ScanResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := s.Scan(repo, ScanOptions{})
		if err == nil {
			_, err = s.ScanStream(repo, out, ScanOptions{})
		}
		done <- outcome{res, err}
	}()
	var got outcome
	select {
	case got = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("scan still running after 30s: a diff line over 1 MiB blocks it")
	}
	if got.err != nil {
		t.Fatalf("scan: %v", got.err)
	}

	if !hasValue(findSecret(got.res, ".env", "DB_PASSWORD"), "Old1Value7x") {
		t.Errorf("Scan: DB_PASSWORD (older commit) not found; secrets: %+v", got.res.Secrets)
	}
	if !hasValue(findSecret(got.res, "z.env", "NEXT_PASSWORD"), "AfterLong9x") {
		t.Errorf("Scan: NEXT_PASSWORD (after the long line) not found; secrets: %+v", got.res.Secrets)
	}
	entries := readStreamEntries(t, out)
	if !hasEntry(entries, ".env", "DB_PASSWORD", "Old1Value7x") {
		t.Errorf("ScanStream: DB_PASSWORD (older commit) not found; entries: %+v", entries)
	}
	if !hasEntry(entries, "z.env", "NEXT_PASSWORD", "AfterLong9x") {
		t.Errorf("ScanStream: NEXT_PASSWORD (after the long line) not found; entries: %+v", entries)
	}
}

// scanLines runs skipLongLines(max) over r through a Scanner whose buffer
// holds max bytes, like newDiffScanner, and returns the lines it yields.
func scanLines(t *testing.T, r io.Reader, max int) []string {
	t.Helper()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, max), max)
	sc.Split(skipLongLines(max))
	var got []string
	for sc.Scan() {
		got = append(got, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("Err = %v, want nil", err)
	}
	return got
}

// TestSkipLongLines checks the split func on its own, whatever the way the
// reader cuts its data. A line, its newline included, that fits in max bytes
// is kept: max-1 bytes before a LF, max-2 before a CRLF (the CR is dropped),
// an empty line, a partial last line. A line of max bytes or more is dropped
// up to its newline, and the lines after it are still read.
func TestSkipLongLines(t *testing.T) {
	const max = 16
	kept := strings.Repeat("k", max-1)
	crlf := strings.Repeat("c", max-2)
	partial := strings.Repeat("p", max-1)
	input := kept + "\n" + // max-1 bytes: kept
		strings.Repeat("d", max) + "\n" + // max bytes: dropped
		strings.Repeat("x", 3*max+5) + "\n" + // several buffers long: dropped
		"\n" + // empty: kept
		crlf + "\r\n" + // max bytes with its CRLF: kept, without the CR
		"crlf\r\n" +
		"last\n" +
		partial // no newline at EOF: kept
	want := []string{kept, "", crlf, "crlf", "last", partial}

	readers := map[string]func(io.Reader) io.Reader{
		"whole":        func(r io.Reader) io.Reader { return r },
		"one byte":     iotest.OneByteReader,
		"half":         iotest.HalfReader,
		"data and EOF": iotest.DataErrReader,
	}
	for name, wrap := range readers {
		t.Run(name, func(t *testing.T) {
			if got := scanLines(t, wrap(strings.NewReader(input)), max); !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestSkipLongLinesDataWithEOF: a reader may return its last data together
// with io.EOF (iotest.DataErrReader). The Scanner stops on a call that
// returns no token once it has seen the EOF, so the call that ends a skipped
// line must also return the next line, or the lines after it are lost.
func TestSkipLongLinesDataWithEOF(t *testing.T) {
	const max = 16
	// 16 and 16 bytes of the long line are skipped, then the reader returns
	// the last 8 bytes of it, its newline and two lines with the EOF.
	input := strings.Repeat("x", 40) + "\nab\ncd\n"
	got := scanLines(t, iotest.DataErrReader(strings.NewReader(input)), max)
	if want := []string{"ab", "cd"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	// A last line without a newline. 48 bytes: the last chunk, returned
	// with the EOF, holds the end of the long line and the three lines.
	got = scanLines(t, iotest.DataErrReader(strings.NewReader(strings.Repeat("x", 39)+"\nab\ncd\nef")), max)
	if want := []string{"ab", "cd", "ef"}; !reflect.DeepEqual(got, want) {
		t.Errorf("with a partial last line: got %q, want %q", got, want)
	}

	// A skipped line that ends the input leaves nothing to read.
	got = scanLines(t, iotest.DataErrReader(strings.NewReader("ab\n"+strings.Repeat("x", 40)+"\n")), max)
	if want := []string{"ab"}; !reflect.DeepEqual(got, want) {
		t.Errorf("skipped line last: got %q, want %q", got, want)
	}
}

// TestScanCurrentReadsPastLongLines: the current-file scans read with a
// bufio.Scanner, whose default limit is 64 KiB. A longer line (a minified
// bundle, an inlined image) ended the reading of its file without a word,
// and the secrets after it were lost. No line of a file the scans read (at
// most maxCurrentFile bytes) is dropped now, not even a last line, without
// a newline, that fills the whole file (edge.env). No git repository is
// needed: the current-file scans only walk the directory.
func TestScanCurrentReadsPastLongLines(t *testing.T) {
	dir := t.TempDir()
	const edge = "DB_PASSWORD=Edge1Value77"
	files := map[string]string{
		"long.env": strings.Repeat("a", 200*1024) + "\nDB_PASSWORD=Sup3rS3cret!\n",
		// The key=value pattern allows leading spaces.
		"edge.env": strings.Repeat(" ", maxCurrentFile-len(edge)) + edge,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"long.env": "Sup3rS3cret!", "edge.env": "Edge1Value77"}
	s := New(config.DefaultConfig())

	res, err := s.ScanCurrent(dir)
	if err != nil {
		t.Fatalf("ScanCurrent: %v", err)
	}
	out := filepath.Join(t.TempDir(), "current.jsonl")
	if _, err := s.ScanCurrentStream(dir, out); err != nil {
		t.Fatalf("ScanCurrentStream: %v", err)
	}
	entries := readStreamEntries(t, out)
	for file, value := range want {
		if !hasValue(findSecret(res, file, "DB_PASSWORD"), value) {
			t.Errorf("ScanCurrent: %s DB_PASSWORD not found; secrets: %+v", file, res.Secrets)
		}
		if !hasEntry(entries, file, "DB_PASSWORD", value) {
			t.Errorf("ScanCurrentStream: %s DB_PASSWORD not found; entries: %+v", file, entries)
		}
	}
}

// TestScanCurrentSkipsNonRegularFiles: filepath.Walk hands over Lstat info, so
// a symlink to /dev/zero passes the size check (the size of the link), and
// os.Open follows it: the scans would read it forever. They must skip a link
// to a file that is not regular, and still read the regular files around it.
func TestScanCurrentSkipsNonRegularFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/zero on Windows")
	}
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Skipf("no /dev/zero: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.env"), []byte("DB_PASSWORD=Okay1Value77\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "z.env")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	s := New(config.DefaultConfig())
	out := filepath.Join(t.TempDir(), "current.jsonl")

	// The scans run in a goroutine, without t, so that a regression fails
	// after the deadline instead of hanging the whole test run.
	type outcome struct {
		res *ScanResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := s.ScanCurrent(dir)
		if err == nil {
			_, err = s.ScanCurrentStream(dir, out)
		}
		done <- outcome{res, err}
	}()
	var got outcome
	select {
	case got = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("scan still running after 30s: a symlink to /dev/zero is read forever")
	}
	if got.err != nil {
		t.Fatalf("scan: %v", got.err)
	}

	if !hasValue(findSecret(got.res, "ok.env", "DB_PASSWORD"), "Okay1Value77") {
		t.Errorf("ScanCurrent: ok.env DB_PASSWORD not found; secrets: %+v", got.res.Secrets)
	}
	entries := readStreamEntries(t, out)
	if !hasEntry(entries, "ok.env", "DB_PASSWORD", "Okay1Value77") {
		t.Errorf("ScanCurrentStream: ok.env DB_PASSWORD not found; entries: %+v", entries)
	}
}

func TestUnquoteCPath(t *testing.T) {
	valid := map[string]string{
		`"b/plain.env"`:              "b/plain.env",
		`"b/t\tab.env"`:              "b/t\tab.env",
		`"b/q\"uote.env"`:            "b/q\"uote.env",
		`"b/back\\slash.env"`:        "b/back\\slash.env",
		`"b/bell\a\b\t\n\v\f\r.env"`: "b/bell\a\b\t\n\v\f\r.env",
		`"b/ctl\001\177.env"`:        "b/ctl\x01\x7f.env",
		`"b/\303\251.env"`:           "b/\u00e9.env",
		"\"b/\u00e9\\\".env\"":       "b/\u00e9\".env",
		// A raw byte that is not valid UTF-8 (core.quotePath=false leaves it
		// as it is) comes out unchanged.
		"\"b/lat\xe9\\\"in.env\"": "b/lat\xe9\"in.env",
		`"b/d \"b/x.env"`:         `b/d "b/x.env`,
		`"b/"`:                    "b/",
	}
	for in, want := range valid {
		if got, ok := unquoteCPath(in); !ok || got != want {
			t.Errorf("unquoteCPath(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}
	for _, in := range []string{
		``, `"`, `b/x`, `"b/x`, `b/x"`, `"b/a"b"`, `"b/a\"`, `"\"`, `"b/\q"`, `"b/\40"`, `"b/\4"`,
		`"b/\477"`, `"b/\089"`, `"b/\x41"`,
	} {
		if got, ok := unquoteCPath(in); ok {
			t.Errorf("unquoteCPath(%q) = %q, true; want false", in, got)
		}
	}
}

func TestDiffHeaderFile(t *testing.T) {
	s := New(config.DefaultConfig()) // ignores *.md
	for line, want := range map[string]string{
		`diff --git a/x.env b/x.env`:                   "x.env",
		`diff --git a/dir/sp ace.env b/dir/sp ace.env`: "dir/sp ace.env",
		`diff --git "a/t\tab.env" "b/t\tab.env"`:       "t\tab.env",
		`diff --git "a/\303\251\".env" "b/é\".env"`:    "é\".env",
		`diff --git a/old.env "b/n\"ew.env"`:           `n"ew.env`,
		`diff --git "a/o\"ld.env" b/new.env`:           "new.env",
		`diff --git "a/d \"b/x.env" "b/d \"b/x.env"`:   `d "b/x.env`,
		// The same path on both sides is read by its length, whatever " b/"
		// it holds.
		`diff --git a/web/.env b/web/.env`:         "web/.env",
		`diff --git a/lib/b/x.env b/lib/b/x.env`:   "lib/b/x.env",
		`diff --git a/plan b/x.env b/plan b/x.env`: "plan b/x.env",
		`diff --git a/ b/x b/ b/x`:                 " b/x",
		// Ignored by the config, quoted or not.
		`diff --git a/x.md b/x.md`:         "",
		`diff --git "a/x\".md" "b/x\".md"`: "",
		// Unreadable: skipped, not guessed.
		`diff --git "a/x" "b/y`:    "",
		`diff --git "a/x" "b/y"z"`: "",
		`diff --git x y`:           "",
	} {
		if got := s.diffHeaderFile(line); got != want {
			t.Errorf("diffHeaderFile(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestNewPathFile(t *testing.T) {
	s := New(config.DefaultConfig()) // ignores *.md
	for line, want := range map[string]string{
		"+++ b/x.env":       "x.env",
		"+++ b/lib/b/x.env": "lib/b/x.env",
		// git ends the line with a tab when the path holds a space.
		"+++ b/plan b/x.env\t":      "plan b/x.env",
		"+++ b/x.env \t":            "x.env ",
		`+++ "b/t\tab.env"`:         "t\tab.env",
		"+++ \"b/q\\\" b/y.env\"\t": `q" b/y.env`,
		// A deleted file has no new path.
		"+++ /dev/null": "",
		// Ignored by the config, quoted or not.
		"+++ b/x.md":     "",
		`+++ "b/x\".md"`: "",
		// Unreadable: skipped, not guessed.
		"+++ b/":    "",
		`+++ "b/x`:  "",
		`+++ "a/x"`: "",
		"+++ x.env": "",
	} {
		if got := s.newPathFile(line); got != want {
			t.Errorf("newPathFile(%q) = %q, want %q", line, got, want)
		}
	}
}

// TestScanFindsFileWithQuotedPath: git still C-quotes a path holding a tab, a
// quote, a backslash or a control character, whatever core.quotePath says:
// the header is diff --git "a/t\tab.env" "b/t\tab.env", with no " b/". The
// secrets of such a file are reported under its real path (unquoted), and are
// not credited to the file printed before it. A quoted path still goes
// through the ignored files.
func TestScanFindsFileWithQuotedPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a tab, a quote or a backslash cannot be part of a Windows file name")
	}
	// Paths sort after a.env, which is printed first and would be credited
	// with their lines.
	quoted := []struct{ path, key, value string }{
		{"back\\slash.env", "SLASH_PASSWORD", "SlashValue777"},
		{"bell\a\x01.env", "BELL_PASSWORD", "BellValue7777"},
		{"d \"b/n.env", "DIR_PASSWORD", "DirValue77777"},
		{"q\"uote.env", "QUOTE_PASSWORD", "QuoteValue777"},
		{"t\tab.env", "TAB_PASSWORD", "TabbedValue77"},
		{"\u00e9\"x.env", "ACCENT_PASSWORD", "AccentValue77"},
	}
	files := map[string]string{
		"a.env":        "DB_PASSWORD=Sup3rS3cret!\n",
		"ign\"ored.md": "IGNORED_PASSWORD=IgnoredValue7\n", // *.md is ignored
	}
	for _, q := range quoted {
		files[q.path] = q.key + "=" + q.value + "\n"
	}
	repo := initTestRepo(t)
	commitFiles(t, repo, files, "add env files")
	s := New(config.DefaultConfig())

	res := mustScan(t, s, repo)
	entries := scanStreamEntries(t, s, repo)
	if !hasValue(findSecret(res, "a.env", "DB_PASSWORD"), "Sup3rS3cret!") {
		t.Errorf("Scan: a.env DB_PASSWORD not found; secrets: %+v", res.Secrets)
	}
	if !hasEntry(entries, "a.env", "DB_PASSWORD", "Sup3rS3cret!") {
		t.Errorf("ScanStream: a.env DB_PASSWORD not found; entries: %+v", entries)
	}
	for _, q := range quoted {
		if !hasValue(findSecret(res, q.path, q.key), q.value) {
			t.Errorf("Scan: %s of %q not found under its path; secrets: %+v", q.key, q.path, res.Secrets)
		}
		if sec := findSecret(res, "a.env", q.key); sec != nil {
			t.Errorf("Scan: %s credited to a.env: %+v", q.key, sec)
		}
		if !hasEntry(entries, q.path, q.key, q.value) {
			t.Errorf("ScanStream: %s of %q not found under its path; entries: %+v", q.key, q.path, entries)
		}
		if hasEntry(entries, "a.env", q.key, q.value) {
			t.Errorf("ScanStream: %s credited to a.env; entries: %+v", q.key, entries)
		}
	}
	// Nothing else: not the ignored file, and no secret under a wrong path.
	if want := 1 + len(quoted); len(res.Secrets) != want {
		t.Errorf("Scan: %d secrets, want %d: %+v", len(res.Secrets), want, res.Secrets)
	}
	if want := 1 + len(quoted); len(entries) != want {
		t.Errorf("ScanStream: %d entries, want %d: %+v", len(entries), want, entries)
	}
}

// TestScanReportsPathsHoldingB: the old parser took the path after the first
// " b/" of the "diff --git a/<old> b/<new>" header, so a path holding " b/"
// (plan b/x.env), or the new path of a file renamed from one, was cut at the
// wrong place. web/.env and lib/b/x.env hold a "b/" without the space. The
// rename comes with a content change, so its diff has a hunk; its header is
// diff --git a/old b/a.env b/new.env.
//
// hunk.env adds two lines that start with "++": in a hunk,
// "+++ b/other.env" is an added line, not the path of another file, and the
// lines after it stay credited to hunk.env. The old "+++" filter dropped
// such lines (api_token here).
func TestScanReportsPathsHoldingB(t *testing.T) {
	const lines = "LINE1=one\nLINE2=two\nLINE3=three\nLINE4=four\nLINE5=five\n"
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{
		"web/.env":     "DB_PASSWORD=WebValue1111\n",
		"lib/b/x.env":  "DB_PASSWORD=LibValue1111\n",
		"plan b/x.env": "DB_PASSWORD=PlanValue111\n",
		"old b/a.env":  lines + "DB_PASSWORD=OldValue1111\n",
		"hunk.env":     "++ b/other.env\n++\"api_token\": \"Plus9Value99\"\nDB_PASSWORD=Hunk1Value77\n",
	}, "add env files")
	gitRun(t, repo, "mv", "old b/a.env", "new.env")
	commitFiles(t, repo, map[string]string{"new.env": lines + "DB_PASSWORD=NewValue2222\n"}, "rename and rotate")
	want := []struct{ file, key, value string }{
		{"web/.env", "DB_PASSWORD", "WebValue1111"},
		{"lib/b/x.env", "DB_PASSWORD", "LibValue1111"},
		{"plan b/x.env", "DB_PASSWORD", "PlanValue111"},
		{"old b/a.env", "DB_PASSWORD", "OldValue1111"},
		{"new.env", "DB_PASSWORD", "NewValue2222"},
		{"hunk.env", "DB_PASSWORD", "Hunk1Value77"},
		{"hunk.env", "api_token", "Plus9Value99"},
	}
	s := New(config.DefaultConfig())

	res := mustScan(t, s, repo)
	entries := scanStreamEntries(t, s, repo)
	for _, w := range want {
		if !hasValue(findSecret(res, w.file, w.key), w.value) {
			t.Errorf("Scan: %s=%s not found under %q; secrets: %+v", w.key, w.value, w.file, res.Secrets)
		}
		if !hasEntry(entries, w.file, w.key, w.value) {
			t.Errorf("ScanStream: %s=%s not found under %q; entries: %+v", w.key, w.value, w.file, entries)
		}
	}
	// Nothing else: no secret under a wrong path.
	if len(res.Secrets) != len(want) {
		t.Errorf("Scan: %d secrets, want %d: %+v", len(res.Secrets), len(want), res.Secrets)
	}
	if len(entries) != len(want) {
		t.Errorf("ScanStream: %d entries, want %d: %+v", len(entries), len(want), entries)
	}
}
