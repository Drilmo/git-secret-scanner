package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Drilmo/git-secret-scanner/internal/config"
)

// Secret represents a found secret
type Secret struct {
	File             string        `json:"file"`
	Key              string        `json:"key"`
	Type             string        `json:"type"`
	ChangeCount      int           `json:"changeCount"`
	TotalOccurrences int           `json:"totalOccurrences"`
	Authors          []string      `json:"authors"`
	History          []SecretValue `json:"history"`
}

// SecretValue represents a specific value of a secret
type SecretValue struct {
	Value       string   `json:"value"`
	MaskedValue string   `json:"maskedValue"`
	Commits     []string `json:"commits"`
	Authors     []string `json:"authors"`
	FirstSeen   string   `json:"firstSeen"`
	LastSeen    string   `json:"lastSeen"`
}

// ScanResult holds the complete scan results
type ScanResult struct {
	Repository   string    `json:"repository"`
	Branch       string    `json:"branch"`
	SecretsFound int       `json:"secretsFound"`
	TotalValues  int       `json:"totalValues"`
	Secrets      []Secret  `json:"secrets"`
	ScanDate     time.Time `json:"scanDate"`
}

// StreamEntry represents a single entry for streaming output
type StreamEntry struct {
	File        string `json:"file"`
	Key         string `json:"key"`
	Value       string `json:"value"`
	MaskedValue string `json:"maskedValue"`
	Type        string `json:"type"`
	Commit      string `json:"commit"`
	Author      string `json:"author"`
	Date        string `json:"date"`
}

// ScanOptions holds scanning options
type ScanOptions struct {
	Branch        string
	ConfigPath    string
	MaxConcurrent int
	OnProgress    func(current, total, found int)
}

// Scanner performs git history scanning
type Scanner struct {
	config             *config.Config
	extractionPatterns []*config.CompiledPattern
}

// New creates a new Scanner
func New(cfg *config.Config) *Scanner {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	return &Scanner{
		config:             cfg,
		extractionPatterns: cfg.GetCompiledPatterns(),
	}
}

// extractKeyValue tries all configured extraction patterns and returns the first match
func (s *Scanner) extractKeyValue(line string) (key, value string, found bool) {
	for _, pattern := range s.extractionPatterns {
		match := pattern.Regex.FindStringSubmatch(line)
		if match != nil && len(match) > pattern.ValueGroup {
			// Group 1 is typically the key, ValueGroup indicates which group contains the value
			key = strings.TrimSpace(match[1])
			value = strings.TrimSpace(match[pattern.ValueGroup])
			return key, value, true
		}
	}
	return "", "", false
}

// Scan performs a full scan of the repository
func (s *Scanner) Scan(repoPath string, opts ScanOptions) (*ScanResult, error) {
	if opts.Branch == "" {
		opts.Branch = "--all"
	}
	if opts.MaxConcurrent == 0 {
		opts.MaxConcurrent = 4
	}

	keywords := s.config.GetAllKeywords()
	secretsIndex := make(map[string]*secretData)
	var mu sync.Mutex
	var totalFound int

	// Process keywords in batches
	sem := make(chan struct{}, opts.MaxConcurrent)
	var wg sync.WaitGroup

	for i, keyword := range keywords {
		wg.Add(1)
		sem <- struct{}{}

		go func(kw string, idx int) {
			defer wg.Done()
			defer func() { <-sem }()

			count := s.searchKeyword(repoPath, kw, opts.Branch, secretsIndex, &mu)

			mu.Lock()
			totalFound += count
			if opts.OnProgress != nil {
				opts.OnProgress(idx+1, len(keywords), totalFound)
			}
			mu.Unlock()
		}(keyword, i)
	}

	wg.Wait()

	// Build result
	secrets := s.buildSecrets(secretsIndex)

	return &ScanResult{
		Repository:   repoPath,
		Branch:       opts.Branch,
		SecretsFound: len(secrets),
		TotalValues:  countTotalValues(secrets),
		Secrets:      secrets,
		ScanDate:     time.Now(),
	}, nil
}

type secretData struct {
	file    string
	key     string
	keyType string
	authors map[string]bool
	values  map[string]*valueData
}

type valueData struct {
	commits   []string
	authors   map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
}

// Output formats of the history scans: searchKeyword (Full) parses
// COMMIT_START| lines, streamKeyword (Stream) COMMIT| lines.
const (
	fullLogFormat   = "--pretty=format:COMMIT_START|%H|%an|%aI"
	streamLogFormat = "--pretty=format:COMMIT|%H|%an|%aI"
)

// ereSpecialChars are the POSIX extended regex special characters. Before
// one of them a backslash makes it literal; before any other character its
// meaning is undefined, and GNU regex reads \< \> \b \w and others as
// operators. regexp.QuoteMeta is not used for that reason: it also escapes
// ] and }, which are ordinary characters in an ERE.
const ereSpecialChars = `\.[()*+?{|^$`

// escapeERE returns a POSIX extended regex that matches s literally.
// The special characters are ASCII and no byte of a multi-byte UTF-8
// sequence is ASCII, so s is walked byte by byte and kept unchanged apart
// from the added backslashes.
func escapeERE(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(ereSpecialChars, s[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// pickaxeArgs returns the git log arguments that keep the commits adding or
// removing a line that contains keyword.
//
// -G, not -S: -S only keeps the commits that change how many times keyword
// occurs, so replacing DB_PASSWORD=old by DB_PASSWORD=new was invisible.
// -G keeps every commit with an added or removed line that matches, and
// prints only the matching files of each commit. git always compiles the
// -G pattern as a POSIX extended regex (--basic-regexp and
// --extended-regexp only apply to --grep, --author and --committer), hence
// escapeERE and no flavour option. -i (--regexp-ignore-case) makes it
// honour Settings.CaseSensitive == false like the line filter does.
func (s *Scanner) pickaxeArgs(keyword string) []string {
	args := []string{"-G" + escapeERE(keyword)}
	if !s.config.Settings.CaseSensitive {
		args = append(args, "-i")
	}
	return args
}

// gitLogArgs returns the arguments of the git command that prints, with
// their diff, the commits of branch adding or removing a line that contains
// keyword. format is fullLogFormat or streamLogFormat.
//
// -c core.quotePath=false makes git print a non-ASCII path as it is
// (é.env) instead of C-quoting it ("b/\303\251.env"), which the " b/"
// parsers would miss. (A path holding a tab, a quote or a backslash is still
// quoted: see diffHeaderFile.) --no-color, --root and the two prefixes pin the
// layout of the output against the user's git configuration: color.ui=always
// wraps the "diff --git" and "+" lines in escape sequences, log.showRoot=false
// hides the diff of the root commit, and diff.noprefix=true drops the "b/"
// the parsers split the path on. All exclusion pathspecs follow a single
// "--".
func (s *Scanner) gitLogArgs(keyword, branch, format string) []string {
	args := []string{"-c", "core.quotePath=false", "log", branch}
	args = append(args, s.pickaxeArgs(keyword)...)
	args = append(args, format, "-p", "--no-color", "--root", "--src-prefix=a/", "--dst-prefix=b/")
	if len(s.config.ExcludeBinaryExtensions) > 0 {
		args = append(args, "--")
		for _, ext := range s.config.ExcludeBinaryExtensions {
			args = append(args, fmt.Sprintf(":!*%s", ext))
		}
	}
	return args
}

// isASCII reports whether every byte of s is ASCII.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// gitLogCommand returns the command of gitLogArgs, to run in repoPath.
//
// LC_ALL=C: under a UTF-8 locale, git -G on macOS skips a changed line
// holding a non-UTF-8 byte before the keyword (git -S did not). In the C
// locale the regex matches bytes, which is enough when it cannot change
// what matches: with a case-sensitive config, or with an ASCII keyword. The
// one case left alone is a non-ASCII keyword with -i: the C locale folds
// ASCII letters only, whereas git -S -i under UTF-8 also folds é/É, so the
// user's locale is kept there and the scan matches as -S did.
func (s *Scanner) gitLogCommand(repoPath, keyword, branch, format string) *exec.Cmd {
	cmd := exec.Command("git", s.gitLogArgs(keyword, branch, format)...)
	cmd.Dir = repoPath
	cmd.Env = os.Environ()
	if s.config.Settings.CaseSensitive || isASCII(keyword) {
		cmd.Env = append(cmd.Env, "LC_ALL=C")
	}
	return cmd
}

// maxDiffLine is the size of the buffer that reads the git output: a diff
// line this long, or longer, is dropped.
const maxDiffLine = 1024 * 1024

// skipLongLines is bufio.ScanLines for a Scanner whose buffer holds max
// bytes, except that a longer line is dropped instead of ending the scan
// with bufio.ErrTooLong. A minified bundle or a source map is one line of
// several MiB: ending the scan there would leave git blocked on a full pipe
// and lose everything printed after that line.
func skipLongLines(max int) bufio.SplitFunc {
	skipping := false
	return func(data []byte, atEOF bool) (int, []byte, error) {
		if skipping {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				return len(data), nil, nil
			}
			skipping = false
			if atEOF && i+1 < len(data) {
				// The Scanner stops on a call that returns no token once the
				// reader is at EOF (a reader may return its last data together
				// with io.EOF): read the next line now rather than lose
				// everything after the skipped one.
				advance, token, err := bufio.ScanLines(data[i+1:], atEOF)
				return i + 1 + advance, token, err
			}
			return i + 1, nil, nil
		}
		advance, token, err := bufio.ScanLines(data, atEOF)
		if advance == 0 && token == nil && err == nil && len(data) >= max {
			skipping = true
			return len(data), nil, nil
		}
		return advance, token, err
	}
}

// newDiffScanner returns a line scanner over the output of gitLogCommand.
func newDiffScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, maxDiffLine), maxDiffLine)
	scanner.Split(skipLongLines(maxDiffLine))
	return scanner
}

// maxCurrentFile is the size of the largest working-tree file the current
// scans read: a larger one is skipped (see readableCurrentFile).
const maxCurrentFile = 1024 * 1024

// readableCurrentFile reports whether the current scans read the file at
// path, of Walk info info: only a regular file, or a link to one, of at most
// maxCurrentFile bytes. Walk gives Lstat info, so a link is followed here: a
// FIFO would block the open, and a device such as /dev/zero has no end.
func readableCurrentFile(path string, info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		st, err := os.Stat(path)
		if err != nil {
			return false
		}
		info = st
	}
	return info.Mode().IsRegular() && info.Size() <= maxCurrentFile
}

// newFileScanner returns a line scanner over a working-tree file of at most
// maxCurrentFile bytes. bufio.Scanner's default limit of 64 KiB ended the
// scan at the first longer line (bufio.ErrTooLong, never checked), and every
// secret after it was lost. The buffer may grow to maxCurrentFile+1 bytes,
// so no line of such a file is dropped, not even a last line, without a
// newline, that fills the whole file. A longer line (the file grew after the
// size check) is dropped by skipLongLines instead of ending the scan. The
// buffer starts at the Scanner's default 4 KiB (nil), not at its maximum:
// each file is read once per keyword.
func newFileScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxCurrentFile+1)
	scanner.Split(skipLongLines(maxCurrentFile + 1))
	return scanner
}

// unquoteCPath undoes the C-style quoting git applies to a path it prints
// between double quotes: the escapes \a \b \t \n \v \f \r \" \\ and \ooo (an
// octal byte). ok is false if q is not one well-formed quoted string.
// strconv.Unquote is not used: it rejects, or turns into U+FFFD, a raw byte
// that is not valid UTF-8, and core.quotePath=false leaves such bytes as
// they are inside a path that is quoted for another reason.
func unquoteCPath(q string) (path string, ok bool) {
	if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
		return "", false
	}
	q = q[1 : len(q)-1]
	b := make([]byte, 0, len(q))
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c == '"' {
			return "", false
		}
		if c != '\\' {
			b = append(b, c)
			continue
		}
		i++
		if i >= len(q) {
			return "", false
		}
		switch c = q[i]; c {
		case 'a':
			b = append(b, '\a')
		case 'b':
			b = append(b, '\b')
		case 't':
			b = append(b, '\t')
		case 'n':
			b = append(b, '\n')
		case 'v':
			b = append(b, '\v')
		case 'f':
			b = append(b, '\f')
		case 'r':
			b = append(b, '\r')
		case '"', '\\':
			b = append(b, c)
		case '0', '1', '2', '3':
			if i+2 >= len(q) || q[i+1] < '0' || q[i+1] > '7' || q[i+2] < '0' || q[i+2] > '7' {
				return "", false
			}
			b = append(b, (c-'0')<<6|(q[i+1]-'0')<<3|(q[i+2]-'0'))
			i += 2
		default:
			return "", false
		}
	}
	return string(b), true
}

// diffHeaderFile returns the path of the file a "diff --git" header
// introduces, or "" if the scan must skip it: a path the config ignores, or
// a header it cannot read. The caller resets its current file to this value,
// so the lines of a skipped file are never credited to the file printed
// before it. When the file has a hunk, its "+++ " line then gives the path
// for sure (newPathFile).
//
// git C-quotes a path holding a tab, a quote, a backslash or a control
// character, whatever core.quotePath says: the header is then
// diff --git "a/t\tab.env" "b/t\tab.env", and the path is the unquoted
// "b/..." string. A header holding ` "b/` is always of that kind, since an
// unquoted path cannot hold a quote. Otherwise the header is
// diff --git a/<old> b/<new>, and a path may hold " b/" itself
// (plan b/x.env). When old and new are the same, the path is found when both
// halves match (sameSidesPath): both sides have the same length, so only the
// middle split can match, and git apply reaches the same answer by trying
// each space. A rename can match too (q -> "q b/q b/q" prints
// "a/q b/q b/q b/q", read as "q b/q"): its "+++ " line corrects it.
// Otherwise (a rename or a copy) it is what follows the first " b/", which is
// wrong when the old path holds " b/": the "+++ " line corrects it.
func (s *Scanner) diffHeaderFile(line string) string {
	file := ""
	if idx := strings.Index(line, ` "b/`); idx != -1 {
		if p, ok := unquoteCPath(line[idx+1:]); ok {
			file = strings.TrimPrefix(p, "b/")
		}
	} else if p, ok := sameSidesPath(strings.TrimPrefix(line, "diff --git ")); ok {
		file = p
	} else if idx := strings.Index(line, " b/"); idx != -1 {
		file = line[idx+3:]
	}
	if file != "" && s.config.ShouldIgnoreFile(file) {
		return ""
	}
	return file
}

// sameSidesPath returns p when rest is "a/" + p + " b/" + p, the end of the
// "diff --git" header of a file that keeps its path. Both sides have the same
// length, so the middle of rest is the one place where they can split.
func sameSidesPath(rest string) (string, bool) {
	n := len(rest) - len("a/ b/")
	if n <= 0 || n%2 != 0 || !strings.HasPrefix(rest, "a/") {
		return "", false
	}
	n /= 2
	p := rest[2 : 2+n]
	if rest[2+n:5+n] != " b/" || rest[5+n:] != p {
		return "", false
	}
	return p, true
}

// newPathFile returns the path of the "+++ " line of a diff header, or "" if
// the scan must skip the lines that follow: a deleted file (+++ /dev/null), a
// path the config ignores, or a line it cannot read. git prints this line
// after the "diff --git" one and before the first hunk of every file that has
// a hunk, so it names the file of every "+" line, renamed or not, whatever
// the header holds. git ends it with a tab when the path holds a space
// (+++ b/plan b/x.env\t); an unquoted path cannot hold a tab, which git
// would quote. A quoted path is unquoted as in diffHeaderFile.
func (s *Scanner) newPathFile(line string) string {
	name := strings.TrimSuffix(strings.TrimPrefix(line, "+++ "), "\t")
	file := ""
	if strings.HasPrefix(name, `"`) {
		if p, ok := unquoteCPath(name); ok && strings.HasPrefix(p, "b/") {
			file = p[len("b/"):]
		}
	} else if strings.HasPrefix(name, "b/") {
		file = name[len("b/"):]
	}
	if file != "" && s.config.ShouldIgnoreFile(file) {
		return ""
	}
	return file
}

func (s *Scanner) searchKeyword(repoPath, keyword, branch string, index map[string]*secretData, mu *sync.Mutex) int {
	// An empty keyword would make -G take the next argument as its pattern.
	if keyword == "" {
		return 0
	}

	cmd := s.gitLogCommand(repoPath, keyword, branch, fullLogFormat)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0
	}

	if err := cmd.Start(); err != nil {
		return 0
	}

	scanner := newDiffScanner(stdout)

	var currentCommit *commitInfo
	var currentFile string
	// inHeader: from a "diff --git" line to the first hunk ("@@") of its
	// file. A "+++ " line there gives the path; in a hunk it is an added line
	// that starts with "++".
	var inHeader bool
	var findings int

	for scanner.Scan() {
		line := scanner.Text()

		if strings.HasPrefix(line, "COMMIT_START|") {
			parts := strings.SplitN(line, "|", 4)
			if len(parts) >= 4 {
				currentCommit = &commitInfo{
					hash:   parts[1],
					author: parts[2],
					date:   parts[3],
				}
				currentFile = ""
				inHeader = false
			}
			continue
		}

		if strings.HasPrefix(line, "diff --git") {
			currentFile = s.diffHeaderFile(line)
			inHeader = true
			continue
		}

		if inHeader && strings.HasPrefix(line, "+++ ") {
			currentFile = s.newPathFile(line)
			continue
		}

		if strings.HasPrefix(line, "@@") {
			inHeader = false
			continue
		}

		if strings.HasPrefix(line, "+") && currentCommit != nil && currentFile != "" {
			content := line[1:]

			// Check if contains keyword
			searchIn := content
			searchFor := keyword
			if !s.config.Settings.CaseSensitive {
				searchIn = strings.ToLower(content)
				searchFor = strings.ToLower(keyword)
			}

			if !strings.Contains(searchIn, searchFor) {
				continue
			}

			// Extract key=value using configured patterns
			key, value, found := s.extractKeyValue(content)
			if !found {
				continue
			}

			if s.config.ShouldIgnoreValue(value) {
				continue
			}

			findings++
			secretKey := fmt.Sprintf("%s|%s", currentFile, key)

			mu.Lock()
			if _, exists := index[secretKey]; !exists {
				index[secretKey] = &secretData{
					file:    currentFile,
					key:     key,
					keyType: keyword,
					authors: make(map[string]bool),
					values:  make(map[string]*valueData),
				}
			}

			entry := index[secretKey]
			entry.authors[currentCommit.author] = true

			if _, exists := entry.values[value]; !exists {
				t, _ := time.Parse(time.RFC3339, currentCommit.date)
				entry.values[value] = &valueData{
					commits:   []string{},
					authors:   make(map[string]bool),
					firstSeen: t,
					lastSeen:  t,
				}
			}

			vd := entry.values[value]
			vd.commits = append(vd.commits, currentCommit.hash)
			vd.authors[currentCommit.author] = true

			t, _ := time.Parse(time.RFC3339, currentCommit.date)
			if t.Before(vd.firstSeen) {
				vd.firstSeen = t
			}
			if t.After(vd.lastSeen) {
				vd.lastSeen = t
			}
			mu.Unlock()
		}
	}

	// Let git finish if the scanner stopped early: Wait would block on a git
	// stuck writing to a pipe nobody reads.
	io.Copy(io.Discard, stdout)
	cmd.Wait()
	return findings
}

type commitInfo struct {
	hash   string
	author string
	date   string
}

func (s *Scanner) buildSecrets(index map[string]*secretData) []Secret {
	secrets := make([]Secret, 0, len(index))

	for _, data := range index {
		history := make([]SecretValue, 0, len(data.values))

		for value, vd := range data.values {
			authors := make([]string, 0, len(vd.authors))
			for a := range vd.authors {
				authors = append(authors, a)
			}

			history = append(history, SecretValue{
				Value:       value,
				MaskedValue: maskSecret(value),
				Commits:     vd.commits,
				Authors:     authors,
				FirstSeen:   vd.firstSeen.Format(time.RFC3339),
				LastSeen:    vd.lastSeen.Format(time.RFC3339),
			})
		}

		// Sort by date
		sort.Slice(history, func(i, j int) bool {
			ti, _ := time.Parse(time.RFC3339, history[i].FirstSeen)
			tj, _ := time.Parse(time.RFC3339, history[j].FirstSeen)
			return ti.Before(tj)
		})

		authors := make([]string, 0, len(data.authors))
		for a := range data.authors {
			authors = append(authors, a)
		}

		totalOccurrences := 0
		for _, h := range history {
			totalOccurrences += len(h.Commits)
		}

		secrets = append(secrets, Secret{
			File:             data.file,
			Key:              data.key,
			Type:             data.keyType,
			ChangeCount:      len(history),
			TotalOccurrences: totalOccurrences,
			Authors:          authors,
			History:          history,
		})
	}

	// Sort by change count
	sort.Slice(secrets, func(i, j int) bool {
		return secrets[i].ChangeCount > secrets[j].ChangeCount
	})

	return secrets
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

func countTotalValues(secrets []Secret) int {
	total := 0
	for _, s := range secrets {
		total += s.ChangeCount
	}
	return total
}

// ScanStream performs streaming scan to file
func (s *Scanner) ScanStream(repoPath, outputPath string, opts ScanOptions) (int, error) {
	if opts.Branch == "" {
		opts.Branch = "--all"
	}

	file, err := CreateOutputFile(outputPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	// Deduplication set: tracks seen (file|key|value) combinations
	seen := make(map[string]bool)

	keywords := s.config.GetAllKeywords()
	var count int

	for i, keyword := range keywords {
		c := s.streamKeyword(repoPath, keyword, opts.Branch, file, seen)
		count += c

		if opts.OnProgress != nil {
			opts.OnProgress(i+1, len(keywords), count)
		}
	}

	return count, nil
}

func (s *Scanner) streamKeyword(repoPath, keyword, branch string, file *os.File, seen map[string]bool) int {
	// An empty keyword would make -G take the next argument as its pattern.
	if keyword == "" {
		return 0
	}

	cmd := s.gitLogCommand(repoPath, keyword, branch, streamLogFormat)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0
	}

	if err := cmd.Start(); err != nil {
		return 0
	}

	scanner := newDiffScanner(stdout)

	var currentCommit *commitInfo
	var currentFile string
	var inHeader bool // see searchKeyword
	var count int

	for scanner.Scan() {
		line := scanner.Text()

		if strings.HasPrefix(line, "COMMIT|") {
			parts := strings.SplitN(line, "|", 4)
			if len(parts) >= 4 {
				currentCommit = &commitInfo{
					hash:   parts[1],
					author: parts[2],
					date:   parts[3],
				}
				currentFile = ""
				inHeader = false
			}
			continue
		}

		if strings.HasPrefix(line, "diff --git") {
			currentFile = s.diffHeaderFile(line)
			inHeader = true
			continue
		}

		if inHeader && strings.HasPrefix(line, "+++ ") {
			currentFile = s.newPathFile(line)
			continue
		}

		if strings.HasPrefix(line, "@@") {
			inHeader = false
			continue
		}

		if strings.HasPrefix(line, "+") && currentCommit != nil && currentFile != "" {
			content := line[1:]

			searchIn := content
			searchFor := keyword
			if !s.config.Settings.CaseSensitive {
				searchIn = strings.ToLower(content)
				searchFor = strings.ToLower(keyword)
			}

			if !strings.Contains(searchIn, searchFor) {
				continue
			}

			// Extract key=value using configured patterns
			key, value, found := s.extractKeyValue(content)
			if !found {
				continue
			}

			if s.config.ShouldIgnoreValue(value) {
				continue
			}

			// Deduplication: check if we've seen this (file|key|value) combination
			dedupeKey := fmt.Sprintf("%s|%s|%s", currentFile, key, value)
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true

			entry := StreamEntry{
				File:        currentFile,
				Key:         key,
				Value:       value,
				MaskedValue: maskSecret(value),
				Type:        keyword,
				Commit:      currentCommit.hash,
				Author:      currentCommit.author,
				Date:        currentCommit.date,
			}

			data, _ := json.Marshal(entry)
			file.WriteString(string(data) + "\n")
			count++
		}
	}

	// Let git finish if the scanner stopped early: Wait would block on a git
	// stuck writing to a pipe nobody reads.
	io.Copy(io.Discard, stdout)
	cmd.Wait()
	return count
}

// GetAllValues extracts all unique secret values from scan result
func GetAllValues(scanResult *ScanResult) []string {
	values := make(map[string]bool)

	for _, secret := range scanResult.Secrets {
		for _, h := range secret.History {
			if h.Value != "" && !strings.Contains(h.Value, "REMOVED") {
				values[h.Value] = true
			}
		}
	}

	valueList := make([]string, 0, len(values))
	for v := range values {
		valueList = append(valueList, v)
	}

	// Sort by length (longest first) for cleaning
	sort.Slice(valueList, func(i, j int) bool {
		return len(valueList[i]) > len(valueList[j])
	})

	return valueList
}

// ScanCurrentStream scans current files and writes to JSONL file as it goes
func (s *Scanner) ScanCurrentStream(repoPath, outputPath string) (int, error) {
	file, err := CreateOutputFile(outputPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	// Deduplication set: tracks seen (file|key|value) combinations
	seen := make(map[string]bool)

	keywords := s.config.GetAllKeywords()
	var count int

	for _, keyword := range keywords {
		c := s.streamCurrentFiles(repoPath, keyword, file, seen)
		count += c
	}

	return count, nil
}

func (s *Scanner) streamCurrentFiles(repoPath, keyword string, outFile *os.File, seen map[string]bool) int {
	var count int

	filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		if info.IsDir() {
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		relPath, err := filepath.Rel(repoPath, path)
		if err != nil {
			relPath = path
		}

		if s.config.ShouldIgnoreFile(relPath) {
			return nil
		}

		for _, ext := range s.config.ExcludeBinaryExtensions {
			if strings.HasSuffix(relPath, ext) {
				return nil
			}
		}

		if !readableCurrentFile(path, info) {
			return nil
		}

		// Search file and write matches to JSONL
		c := s.streamFileMatches(relPath, path, keyword, outFile, seen)
		count += c
		return nil
	})

	return count
}

func (s *Scanner) streamFileMatches(relPath, fullPath, keyword string, outFile *os.File, seen map[string]bool) int {
	file, err := os.Open(fullPath)
	if err != nil {
		return 0
	}
	defer file.Close()

	fileScanner := newFileScanner(file)
	keywordLower := strings.ToLower(keyword)
	var count int

	for fileScanner.Scan() {
		line := fileScanner.Text()

		if !s.config.Settings.CaseSensitive {
			if !strings.Contains(strings.ToLower(line), keywordLower) {
				continue
			}
		} else {
			if !strings.Contains(line, keyword) {
				continue
			}
		}

		// Extract key=value using configured patterns
		key, value, found := s.extractKeyValue(line)
		if !found {
			continue
		}

		if s.config.ShouldIgnoreValue(value) {
			continue
		}

		// Deduplication: check if we've seen this (file|key|value) combination
		dedupeKey := fmt.Sprintf("%s|%s|%s", relPath, key, value)
		if seen[dedupeKey] {
			continue
		}
		seen[dedupeKey] = true

		entry := StreamEntry{
			File:        relPath,
			Key:         key,
			Value:       value,
			MaskedValue: maskSecret(value),
			Type:        keyword,
			Commit:      "current",
			Author:      "current",
			Date:        time.Now().Format(time.RFC3339),
		}

		data, _ := json.Marshal(entry)
		outFile.WriteString(string(data) + "\n")
		count++
	}

	return count
}

// ScanCurrent scans only current files (no history) - fast mode
func (s *Scanner) ScanCurrent(repoPath string) (*ScanResult, error) {
	keywords := s.config.GetAllKeywords()
	secretsIndex := make(map[string]*secretData)

	for _, keyword := range keywords {
		s.grepCurrentFiles(repoPath, keyword, secretsIndex)
	}

	secrets := s.buildSecrets(secretsIndex)

	return &ScanResult{
		Repository:   repoPath,
		Branch:       "HEAD (current files)",
		SecretsFound: len(secrets),
		TotalValues:  countTotalValues(secrets),
		Secrets:      secrets,
		ScanDate:     time.Now(),
	}, nil
}

func (s *Scanner) grepCurrentFiles(repoPath, keyword string, index map[string]*secretData) {
	// Walk all files in the repository (including untracked files)
	filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // Skip files we can't access
		}

		// Skip directories
		if info.IsDir() {
			// Skip .git directory
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		// Get relative path
		relPath, err := filepath.Rel(repoPath, path)
		if err != nil {
			relPath = path
		}

		// Check if file should be ignored
		if s.config.ShouldIgnoreFile(relPath) {
			return nil
		}

		// Check if should exclude binary extensions
		for _, ext := range s.config.ExcludeBinaryExtensions {
			if strings.HasSuffix(relPath, ext) {
				return nil
			}
		}

		if !readableCurrentFile(path, info) {
			return nil
		}

		// Read and search file
		s.searchFileForKeyword(relPath, path, keyword, index)
		return nil
	})
}

func (s *Scanner) searchFileForKeyword(relPath, fullPath, keyword string, index map[string]*secretData) {
	file, err := os.Open(fullPath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := newFileScanner(file)
	keywordLower := strings.ToLower(keyword)

	for scanner.Scan() {
		line := scanner.Text()

		// Check if line contains keyword (case insensitive)
		if !s.config.Settings.CaseSensitive {
			if !strings.Contains(strings.ToLower(line), keywordLower) {
				continue
			}
		} else {
			if !strings.Contains(line, keyword) {
				continue
			}
		}

		// Extract key=value using configured patterns
		key, value, found := s.extractKeyValue(line)
		if !found {
			continue
		}

		if s.config.ShouldIgnoreValue(value) {
			continue
		}

		secretKey := fmt.Sprintf("%s|%s", relPath, key)

		if _, exists := index[secretKey]; !exists {
			index[secretKey] = &secretData{
				file:    relPath,
				key:     key,
				keyType: keyword,
				authors: make(map[string]bool),
				values:  make(map[string]*valueData),
			}
		}

		entry := index[secretKey]
		entry.authors["current"] = true

		if _, exists := entry.values[value]; !exists {
			entry.values[value] = &valueData{
				commits:   []string{"current"},
				authors:   map[string]bool{"current": true},
				firstSeen: time.Now(),
				lastSeen:  time.Now(),
			}
		}
	}
}

// ScanBoth scans both current files and git history, combining results
func (s *Scanner) ScanBoth(repoPath string, opts ScanOptions) (*ScanResult, error) {
	// First scan current files
	currentResult, err := s.ScanCurrent(repoPath)
	if err != nil {
		return nil, err
	}

	// Then scan git history
	historyResult, err := s.Scan(repoPath, opts)
	if err != nil {
		return nil, err
	}

	// Merge results: combine secrets from both sources
	secretsMap := make(map[string]*Secret)

	// Add secrets from current files
	for i := range currentResult.Secrets {
		secret := &currentResult.Secrets[i]
		key := fmt.Sprintf("%s|%s", secret.File, secret.Key)
		secretsMap[key] = secret
	}

	// Add/merge secrets from history
	for i := range historyResult.Secrets {
		secret := &historyResult.Secrets[i]
		key := fmt.Sprintf("%s|%s", secret.File, secret.Key)

		if existing, ok := secretsMap[key]; ok {
			// Merge: add history values and authors
			existingValues := make(map[string]bool)
			for _, h := range existing.History {
				existingValues[h.Value] = true
			}

			for _, h := range secret.History {
				if !existingValues[h.Value] {
					existing.History = append(existing.History, h)
					existing.ChangeCount++
				}
			}

			for _, author := range secret.Authors {
				found := false
				for _, a := range existing.Authors {
					if a == author {
						found = true
						break
					}
				}
				if !found {
					existing.Authors = append(existing.Authors, author)
				}
			}
			existing.TotalOccurrences += secret.TotalOccurrences
		} else {
			secretsMap[key] = secret
		}
	}

	// Build result slice
	secrets := make([]Secret, 0, len(secretsMap))
	for _, secret := range secretsMap {
		secrets = append(secrets, *secret)
	}

	// Sort by change count
	sort.Slice(secrets, func(i, j int) bool {
		return secrets[i].ChangeCount > secrets[j].ChangeCount
	})

	return &ScanResult{
		Repository:   repoPath,
		Branch:       fmt.Sprintf("%s + current files", opts.Branch),
		SecretsFound: len(secrets),
		TotalValues:  countTotalValues(secrets),
		Secrets:      secrets,
		ScanDate:     time.Now(),
	}, nil
}

// ScanBothStream scans both current files and git history to JSONL
func (s *Scanner) ScanBothStream(repoPath, outputPath string, opts ScanOptions) (int, error) {
	file, err := CreateOutputFile(outputPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	// Deduplication set: tracks seen (file|key|value) combinations
	seen := make(map[string]bool)

	var count int

	// First scan current files
	keywords := s.config.GetAllKeywords()
	for _, keyword := range keywords {
		c := s.streamCurrentFiles(repoPath, keyword, file, seen)
		count += c
	}

	// Then scan git history
	if opts.Branch == "" {
		opts.Branch = "--all"
	}

	for _, keyword := range keywords {
		c := s.streamKeyword(repoPath, keyword, opts.Branch, file, seen)
		count += c
	}

	return count, nil
}
