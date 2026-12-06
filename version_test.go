package proofage

import (
	"os"
	"regexp"
	"testing"
)

func TestChangelogNewestHeadingIsTheVersion(t *testing.T) {
	raw, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("CHANGELOG.md has no '## [x.y.z]' heading")
	}
	if string(m[1]) != Version {
		t.Fatalf("the newest CHANGELOG heading is %s, Version is %s", m[1], Version)
	}
}
