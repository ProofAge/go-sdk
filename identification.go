package proofage

import (
	"runtime"
	"strings"
)

const (
	sdkHeaderName = "X-ProofAge-Sdk"
	ownTokenName  = "go"
)

// validToken reports whether s is one "<name>/<version>" token: printable ASCII, no
// spaces, exactly one slash, both sides non-empty. It is the shape every ProofAge SDK
// sends, so the API can split the header on single spaces.
func validToken(s string) bool {
	slash := strings.IndexByte(s, '/')
	if slash <= 0 || slash == len(s)-1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == slash {
			continue
		}
		if c < 0x21 || c > 0x7E || c == '/' {
			return false
		}
	}
	return true
}

// buildSDKHeader returns the X-ProofAge-Sdk value: the wrapper tokens, outermost
// first, then "go/<Version>". A wrapper token named go (any case) is dropped, so the
// SDK's own token can never be replaced, repeated or moved out of last place.
func buildSDKHeader(wrapperTokens []string) (string, error) {
	tokens := make([]string, 0, len(wrapperTokens)+1)
	for _, tok := range wrapperTokens {
		if !validToken(tok) {
			return "", &ConfigError{
				Field:   "SDKTokens",
				Message: "invalid entry " + quote(tok) + `: expected "<name>/<version>" in printable ASCII with no spaces, e.g. "shopify-app/1.4.0"`,
			}
		}
		if !strings.EqualFold(tok[:strings.IndexByte(tok, '/')], ownTokenName) {
			tokens = append(tokens, tok)
		}
	}
	tokens = append(tokens, ownTokenName+"/"+Version)
	return strings.Join(tokens, " "), nil
}

// resolveUserAgent returns the caller's User-Agent, checked once here so a value
// net/http would refuse fails at construction and not on every request, or the default.
func resolveUserAgent(userAgent string) (string, error) {
	if strings.TrimSpace(userAgent) == "" {
		return defaultUserAgent(), nil
	}
	for i := 0; i < len(userAgent); i++ {
		if userAgent[i] < 0x20 || userAgent[i] > 0x7E {
			return "", &ConfigError{Field: "UserAgent", Message: "use printable ASCII only, with no line breaks"}
		}
	}
	return userAgent, nil
}

// defaultUserAgent is "ProofAge-Go/<Version> (Go <ver>; <GOOS>/<GOARCH>)".
func defaultUserAgent() string {
	return "ProofAge-Go/" + Version + " (Go " + cleanGoVersion(runtime.Version()) + "; " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

// cleanGoVersion drops the "go" prefix of runtime.Version() and reduces the rest to
// [A-Za-z0-9.+_-], at most 32 characters: a development build reports something like
// "devel go1.28-abc123 Mon Jan 2 ...".
func cleanGoVersion(v string) string {
	v = strings.TrimPrefix(v, "go")
	var b strings.Builder
	for i := 0; i < len(v) && b.Len() < 32; i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '+' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// quote is a small strconv.Quote without importing it into every file.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7F:
			b.WriteString("?")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
