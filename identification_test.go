package proofage

import (
	"strings"
	"testing"
)

func TestBuildSDKHeader(t *testing.T) {
	got, err := buildSDKHeader([]string{"shopify-app/1.4.0", "Go/9.9", "wp/2"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "shopify-app/1.4.0 wp/2 go/" + Version; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	got, err = buildSDKHeader(nil)
	if err != nil || got != "go/"+Version {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestBuildSDKHeaderRejectsBadTokens(t *testing.T) {
	for _, tok := range []string{"", "noslash", "a/b/c", "a b/1", "a/", "/1", "a/b c", "café/1", "a/b\n", "a\t/1", ".../x/y"} {
		if _, err := buildSDKHeader([]string{tok}); err == nil {
			t.Errorf("%q accepted", tok)
		} else if ce, ok := err.(*ConfigError); !ok || ce.Field != "SDKTokens" {
			t.Errorf("%q: error %v is not a ConfigError for SDKTokens", tok, err)
		}
	}
	// A slash is allowed inside neither name nor version, but dots and dashes are.
	if _, err := buildSDKHeader([]string{"my-app.x/1.0.0-rc.1+build"}); err != nil {
		t.Fatal(err)
	}
}

func TestResolveUserAgent(t *testing.T) {
	ua, err := resolveUserAgent("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ua, "ProofAge-Go/"+Version+" (Go ") || !strings.HasSuffix(ua, ")") || !strings.Contains(ua, "; ") {
		t.Fatalf("default user agent %q", ua)
	}
	if ua, err := resolveUserAgent("my app/1"); err != nil || ua != "my app/1" {
		t.Fatalf("%q %v", ua, err)
	}
	for _, bad := range []string{"line\nbreak", "café", "tab\t", "del\x7f"} {
		if _, err := resolveUserAgent(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCleanGoVersion(t *testing.T) {
	cases := map[string]string{
		"go1.27.4":                    "1.27.4",
		"go1.25rc1":                   "1.25rc1",
		"devel go1.28-abc123 Mon Jan": "develgo1.28-abc123MonJan",
		"go1.24.0 X:boringcrypto":     "1.24.0Xboringcrypto",
	}
	for in, want := range cases {
		if got := cleanGoVersion(in); got != want {
			t.Errorf("cleanGoVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanGoVersion("go" + strings.Repeat("1", 80)); len(got) != 32 {
		t.Errorf("not cut to 32: %d", len(got))
	}
}
