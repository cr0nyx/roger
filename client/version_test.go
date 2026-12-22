package main

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestDocumentedVersionMatchesRogerVersion(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine version test source path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../.."))

	readme, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatalf("read README version: %v", err)
	}
	match := regexp.MustCompile(`(?m)^([0-9]+\.[0-9]+(?:\.[0-9]+)?) — see the \[change log\]`).FindSubmatch(readme)
	if len(match) != 2 {
		t.Fatal("README version line was not found")
	}
	if got := string(match[1]); got != version {
		t.Fatalf("README version = %q, Roger version = %q", got, version)
	}

	changelog, err := os.ReadFile(filepath.Join(repoRoot, "CHANGELOG.md"))
	if err != nil {
		t.Fatalf("read changelog version: %v", err)
	}
	if heading := "### " + version + ":"; !strings.Contains(string(changelog), heading) {
		t.Fatalf("CHANGELOG.md does not contain current version heading %q", heading)
	}
}
