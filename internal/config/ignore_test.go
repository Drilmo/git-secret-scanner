package config

import (
	"os"
	"testing"
)

type ignoreCase struct {
	value string
	want  bool
}

func runIgnoreCases(t *testing.T, cfg *Config, cases []ignoreCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			if got := cfg.ShouldIgnoreValue(tc.value); got != tc.want {
				t.Errorf("ShouldIgnoreValue(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestShouldIgnoreValueKeepsRealSecrets(t *testing.T) {
	cfg := DefaultConfig()
	runIgnoreCases(t, cfg, []ignoreCase{
		{"MyDefault2024", false},
		{"MyTest2024!", false},
		{"Example!2024", false},
		{"Passxxx99", false},
		{"Sup3rS3cret!", false},
		{"abc_your_key", false},
	})
}

func TestShouldIgnoreValueDropsPlaceholders(t *testing.T) {
	cfg := DefaultConfig()
	runIgnoreCases(t, cfg, []ignoreCase{
		{"changeme", true},
		{"CHANGEME", true},
		{"example", true},
		{"test", true},
		{"dummy", true},
		{"fake", true},
		{"xxx", true},
		{"XXXXXXXX", true},
		{"-----", true},
		{"${DB_PASS}", true},
		{"{{ .Password }}", true},
		{"your_password_here", true},
		{"YOUR_API_KEY", true},
		{"<your_token>", true},
		{"***REMOVED***", true},
		{"null", true},
		{"TODO", true},
		{`"changeme"`, true},
		{`'TODO'`, true},
		// template markers in the middle of the value
		{"prefix{{x", true},
		{"abc%sdef", true},
		{"abc***def", true},
		{"key<value>x", true},
	})
}

func TestShouldIgnoreValueCaseSensitive(t *testing.T) {
	t.Run("custom list", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Settings.CaseSensitive = true
		cfg.IgnoredValues = []string{"changeme", "xxx", "your_", "${"}
		runIgnoreCases(t, cfg, []ignoreCase{
			{"changeme", true},
			{"xxxx", true},
			{"your_token", true},
			{"pre${VAR}post", true},
			{"CHANGEME", false},
			{"XXXXXXXX", false},
			{"YOUR_TOKEN", false},
		})
	})

	t.Run("default list", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Settings.CaseSensitive = true
		runIgnoreCases(t, cfg, []ignoreCase{
			{"TODO", true},
			{"CHANGEME", true},
			{"Changeme", false},
		})
	})
}

func TestShouldIgnoreValueLegacyPatternsFile(t *testing.T) {
	jsonContent := `{"ignoredValues": ["${", "YOUR_", "xxx", "CHANGE_ME", "example", "test"]}`

	tmpFile, err := os.CreateTemp("", "test_config_*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(jsonContent); err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()

	cfg, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	runIgnoreCases(t, cfg, []ignoreCase{
		{"pre${VAR}post", true},
		{"YOUR_API_KEY", true},
		{"xxxx", true},
		{"change_me", true},
		{"Example", true},
		{"test", true},
		{"MyExample1", false},
		{"Testing123!", false},
		{"Passxxx99", false},
	})
}
