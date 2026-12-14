// Package signature builds and checks the HMAC signatures of the ProofAge API.
//
// It signs outgoing /v1 requests (the canonical request, the query string
// normaliser) and verifies incoming webhooks. It imports no net/http and no
// net/url, so it also builds for wasip1 and TinyGo, and every algorithm in it
// (HMAC-SHA256, SHA-256) is approved for Go's FIPS 140-3 mode.
//
// The golden vectors in testdata/sdk-standard/fixtures/hmac-vectors.json are shared by every ProofAge
// SDK and by the API's own test suite.
package signature

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

// KeyUsable reports whether secret can key an HMAC in this process. It is false only in
// Go's FIPS 140-only mode (GODEBUG=fips140=only) for a key shorter than 14 bytes, where
// crypto/hmac panics; real ProofAge secret keys are far longer.
func KeyUsable(secret string) (usable bool) {
	defer func() {
		if recover() != nil {
			usable = false
		}
	}()
	hmac.New(sha256.New, []byte(secret)).Write(nil)
	return true
}

// HMACHex returns the lower-case hex HMAC-SHA256 of message under secret. It panics in Go's
// FIPS 140-only mode (GODEBUG=fips140=only) when secret is shorter than 14 bytes; check
// with KeyUsable first.
func HMACHex(secret string, message []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

// SHA256Hex returns the lower-case hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// RawURLEncode is PHP's rawurlencode: RFC 3986 percent-encoding that leaves only
// A-Z a-z 0-9 - _ . ~ bare. A space is %20 and the hex digits are upper case.
func RawURLEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0F])
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

// QueryString returns the query string exactly as the API signs it (Symfony's
// normalised form): keys sorted, keys and values percent-encoded as PHP's
// rawurlencode does, parameters with an empty value dropped. It returns "" when
// nothing is left. The client sends this same string, so the server's own
// normalisation is a no-op.
func QueryString(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if v == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, RawURLEncode(k)+"="+RawURLEncode(params[k]))
	}
	return strings.Join(parts, "&")
}

// target is the part both canonical forms start with: METHOD, path and the query.
func target(method, path, normalizedQuery string) string {
	t := asciiUpper(method) + path
	if normalizedQuery != "" {
		t += "?" + normalizedQuery
	}
	return t
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

func timestampPrefix(timestamp string) string {
	if timestamp == "" {
		return ""
	}
	return timestamp + "."
}

// CanonicalJSON returns the string a JSON or body-less request is signed over:
//
//	{timestamp}.METHOD/v1/path?query<raw body>
//
// normalizedQuery is the output of QueryString (without the "?"). With an empty
// timestamp the legacy form, without the "{timestamp}." prefix, is returned.
func CanonicalJSON(method, path, normalizedQuery string, body []byte, timestamp string) string {
	return timestampPrefix(timestamp) + target(method, path, normalizedQuery) + string(body)
}

// CanonicalMultipart returns the string a multipart (file) request is signed over:
//
//	{timestamp}.METHOD/v1/path?query \n fields \n file hashes
//
// fields is built like PHP's http_build_query(ksort_recursive($fields), ”, '&',
// PHP_QUERY_RFC3986): keys sorted at every level, nested maps and slices as
// name[key]=value, booleans as 1 and 0, nil values dropped. fileHashes are the hex
// SHA-256 digests of the uploaded files; they are sorted and comma-joined. With
// an empty timestamp the legacy form is returned.
func CanonicalMultipart(method, path, normalizedQuery string, fields map[string]any, fileHashes []string, timestamp string) string {
	hashes := append([]string(nil), fileHashes...)
	sort.Strings(hashes)
	return timestampPrefix(timestamp) + target(method, path, normalizedQuery) +
		"\n" + buildQuery(fields) + "\n" + strings.Join(hashes, ",")
}

func buildQuery(fields map[string]any) string {
	var parts []string
	for _, k := range sortedKeys(fields) {
		walk(RawURLEncode(k), fields[k], &parts)
	}
	return strings.Join(parts, "&")
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// walk appends the name=value pairs of one value. prefix is already percent-encoded
// except for the brackets, which PHP encodes too (%5B, %5D).
func walk(prefix string, value any, parts *[]string) {
	switch v := value.(type) {
	case nil:
		return
	case map[string]any:
		for _, k := range sortedKeys(v) {
			walk(prefix+"%5B"+RawURLEncode(k)+"%5D", v[k], parts)
		}
	case map[string]string:
		m := make(map[string]any, len(v))
		for k, s := range v {
			m[k] = s
		}
		walk(prefix, m, parts)
	case []any:
		for i, item := range v {
			walk(prefix+"%5B"+strconv.Itoa(i)+"%5D", item, parts)
		}
	case []string:
		for i, item := range v {
			walk(prefix+"%5B"+strconv.Itoa(i)+"%5D", item, parts)
		}
	default:
		*parts = append(*parts, prefix+"="+RawURLEncode(scalarString(v)))
	}
}

// scalarString is the string PHP would make of a scalar. Anything with a String
// method (such as a json.Number) is used through it, so the package needs no
// encoding/json.
func scalarString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		if v {
			return "1"
		}
		return "0"
	case int:
		return strconv.Itoa(v)
	case int8:
		return strconv.FormatInt(int64(v), 10)
	case int16:
		return strconv.FormatInt(int64(v), 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint8:
		return strconv.FormatUint(uint64(v), 10)
	case uint16:
		return strconv.FormatUint(uint64(v), 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float32:
		return strconv.FormatFloat(float64(v), 'f', -1, 32)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case interface{ String() string }:
		return v.String()
	}
	return ""
}
