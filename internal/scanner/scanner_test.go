package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Drilmo/git-secret-scanner/internal/config"
)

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
// the user's and the system git configuration.
func initTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repo := t.TempDir()
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "config", "user.name", "Test")
	gitRun(t, repo, "config", "user.email", "test@example.com")
	gitRun(t, repo, "config", "commit.gpgsign", "false")
	return repo
}

// commitFiles writes files (name -> content) in repo and commits them all.
func commitFiles(t *testing.T, repo string, files map[string]string, message string) {
	t.Helper()
	args := []string{"add", "-f", "--"}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644); err != nil {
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
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repo := t.TempDir()
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "config", "user.name", "Test")
	gitRun(t, repo, "config", "user.email", "test@example.com")
	gitRun(t, repo, "config", "commit.gpgsign", "false")

	content := "DB_PASSWORD=Sup3rS3cret!\nAPI_KEY=abcd1234efgh\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "add", "-f", ".env")
	gitRun(t, repo, "commit", "-q", "-m", "add env")

	s := New(config.DefaultConfig())
	want := map[string]string{"DB_PASSWORD": "Sup3rS3cret!", "API_KEY": "abcd1234efgh"}

	// Full mode
	res, err := s.Scan(repo, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for key, val := range want {
		found := false
		for _, sec := range res.Secrets {
			if sec.File != ".env" || sec.Key != key {
				continue
			}
			for _, h := range sec.History {
				if h.Value == val {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("Scan: secret %s=%s not found; got %d secrets: %+v", key, val, len(res.Secrets), res.Secrets)
		}
	}

	// Stream mode
	out := filepath.Join(t.TempDir(), "scan.jsonl")
	if _, err := s.ScanStream(repo, out, ScanOptions{}); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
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
	for key, val := range want {
		found := false
		for _, e := range entries {
			if e.File == ".env" && e.Key == key && e.Value == val {
				found = true
			}
		}
		if !found {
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
	want := []string{"-c", "core.quotePath=false", "log", "--all", `-Gapi\.key`, "-i", streamLogFormat, "-p", "--"}
	for _, ext := range cfg.ExcludeBinaryExtensions {
		want = append(want, ":!*"+ext)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	cfg2 := config.DefaultConfig()
	cfg2.ExcludeBinaryExtensions = nil
	got = New(cfg2).gitLogArgs("password", "main", fullLogFormat)
	want = []string{"-c", "core.quotePath=false", "log", "main", "-Gpassword", "-i", fullLogFormat, "-p"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("no exclusions: got %v, want %v", got, want)
	}
}

func TestGitLogCommandForcesCLocale(t *testing.T) {
	t.Setenv("LC_ALL", "en_US.UTF-8")
	s := New(config.DefaultConfig())
	cmd := s.gitLogCommand("/repo", "password", "--all", fullLogFormat)
	if cmd.Dir != "/repo" {
		t.Errorf("Dir = %q, want /repo", cmd.Dir)
	}
	if got, want := cmd.Args[1:], s.gitLogArgs("password", "--all", fullLogFormat); !reflect.DeepEqual(got, want) {
		t.Errorf("args: got %v, want %v", got, want)
	}
	// exec uses the last value of a duplicated variable.
	last := ""
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "LC_ALL=") {
			last = kv
		}
	}
	if last != "LC_ALL=C" {
		t.Errorf("LC_ALL: got %q, want LC_ALL=C", last)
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
