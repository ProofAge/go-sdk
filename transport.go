package proofage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

const (
	// secondWaitMargin is added to a wait for the next second, because a timer can wake early.
	secondWaitMargin = 50 * time.Millisecond
	// maxResponseBytes caps how much of a JSON or error answer is read.
	maxResponseBytes = 32 << 20

	downloadAccept = "application/json, */*;q=0.8"

	codeIdempotencyInProgress = "IDEMPOTENCY_KEY_IN_PROGRESS"
	codeTimestampOutOfRange   = "TIMESTAMP_OUT_OF_RANGE"
	codeReplayedRequest       = "REPLAYED_REQUEST"
	codeReauthRateLimited     = "REAUTH_RATE_LIMITED"
)

// RequestOption changes one call.
type RequestOption func(*requestOptions)

type requestOptions struct {
	idempotencyKey string
}

// WithIdempotencyKey sets the Idempotency-Key of a create call: 1 to 255 printable ASCII
// characters (0x21 to 0x7E). Without it a create sends a fresh UUID v4 per call, reused by
// that call's own retries. Pass your own key to make a call that you repeat yourself (after
// a crash, from a queue) create at most one resource: the same key and request within 24
// hours returns the first response.
func WithIdempotencyKey(key string) RequestOption {
	return func(o *requestOptions) { o.idempotencyKey = key }
}

func applyOptions(opts []RequestOption) requestOptions {
	var o requestOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

func validIdempotencyKey(key string) bool {
	if len(key) < 1 || len(key) > 255 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7E {
			return false
		}
	}
	return true
}

// newUUIDv4 returns a random UUID v4 from crypto/rand.
func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0F | 0x40
	b[8] = b[8]&0x3F | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// uuidError reports that no random bytes were available for an Idempotency-Key.
func uuidError(err error) error {
	return &ConfigError{Field: "IdempotencyKey", Message: "cannot generate one, no random bytes: " + err.Error()}
}

// call is one prepared request: everything but the timestamp and signature, which are
// made per attempt.
type call struct {
	method   string
	endpoint string // relative to /{version}/, path segments escaped, no query
	query    string // normalised, as signed and sent
	body     []byte // raw JSON body, or the whole multipart body
	// contentType is the Content-Type header, "" when the call has no body.
	contentType string
	// multipart calls are signed over their fields and file hashes, not their bytes.
	multipart  bool
	fields     map[string]any
	fileHashes []string
	idemKey    string
	accept     string
}

func (cl *call) isRead() bool {
	m := strings.ToUpper(cl.method)
	return m == http.MethodGet || m == http.MethodHead
}

func (c *core) path(cl *call) string { return "/" + c.version + "/" + cl.endpoint }

func (c *core) canonical(cl *call, ts string) string {
	if cl.multipart {
		return signature.CanonicalMultipart(cl.method, c.path(cl), cl.query, cl.fields, cl.fileHashes, ts)
	}
	return signature.CanonicalJSON(cl.method, c.path(cl), cl.query, cl.body, ts)
}

// newRequest builds one attempt's request: the exact signed path and query on the URL,
// and the headers that depend on the clock.
func (c *core) newRequest(ctx context.Context, cl *call, ts string) (*http.Request, error) {
	target := c.baseURL + c.path(cl)
	if cl.query != "" {
		target += "?" + cl.query
	}
	var body io.Reader
	if len(cl.body) > 0 {
		body = bytes.NewReader(cl.body)
	}
	req, err := http.NewRequestWithContext(ctx, cl.method, target, body)
	if err != nil {
		return nil, err
	}
	h := req.Header
	h.Set("X-ProofAge-Sdk", c.sdkHeader)
	h.Set("User-Agent", c.userAgent)
	h.Set("Accept", cl.accept)
	h.Set("X-API-Key", c.apiKey)
	h.Set("X-Timestamp", ts)
	h.Set("X-HMAC-Signature", c.sign([]byte(c.canonical(cl, ts))))
	if cl.idemKey != "" {
		h.Set("Idempotency-Key", cl.idemKey)
	}
	if cl.contentType != "" && len(cl.body) > 0 {
		h.Set("Content-Type", cl.contentType)
	}
	return req, nil
}

// currentSecond is the (offset) clock in whole Unix seconds.
func (c *core) currentSecond() int64 {
	return (c.clock().UnixMilli() + c.offsetMillis.Load()) / 1000
}

func (c *core) timestamp() string { return strconv.FormatInt(c.currentSecond(), 10) }

// untilNewSecond waits until the clock is in a different whole second than previous, the
// second of the attempt just made. A signature covers whole seconds, so a re-attempt of
// the same request in the same second would repeat it and be refused as a replay. The wait
// carries a margin and the clock is checked again, a bounded number of times, in case a
// test clock does not advance.
func (c *core) untilNewSecond(ctx context.Context, previous int64) error {
	for i := 0; i < 10; i++ {
		if c.currentSecond() != previous {
			return nil
		}
		before := c.clock()
		ms := before.UnixMilli() + c.offsetMillis.Load()
		wait := time.Duration(1000-ms%1000)*time.Millisecond + secondWaitMargin
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
		if c.clock().Equal(before) {
			// The clock did not move at all (a frozen test clock): waiting again cannot help.
			return nil
		}
	}
	return nil
}

// learnClockOffset, on a 401 TIMESTAMP_OUT_OF_RANGE with a parseable Date header, stores
// the server's time minus the local clock and reports that the request is worth sending
// once more.
func (c *core) learnClockOffset(status int, header http.Header, body []byte) bool {
	if status != http.StatusUnauthorized || parseErrorBody(body).code() != codeTimestampOutOfRange {
		return false
	}
	server, err := http.ParseTime(header.Get("Date"))
	if err != nil {
		return false
	}
	c.offsetMillis.Store(server.UnixMilli() - c.clock().UnixMilli())
	return true
}

// retryAfter parses a Retry-After header (delta-seconds or an HTTP date).
func (c *core) retryAfter(h http.Header) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(v, 64); err == nil && secs >= 0 && secs < 1e9 {
		return time.Duration(secs * float64(time.Second)), true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(c.clock())
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// neverSent reports whether err certainly happened before a byte of the request left: DNS
// failed, or the connection was refused, unreachable or timed out while dialing.
func neverSent(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// permanentError marks a failure that a repeat cannot cure (a request that cannot be built,
// an answer over the size cap): it is returned at once, without a backoff or another attempt.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

type response struct {
	status int
	header http.Header
	body   []byte
}

// attempt sends one request under the per-attempt timeout and reads its body.
func (c *core) attempt(ctx context.Context, cl *call, ts string) (*response, error) {
	actx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := c.newRequest(actx, cl, ts)
	if err != nil {
		return nil, &permanentError{err}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBytes {
		return nil, &permanentError{errors.New("response body is larger than 32 MiB")}
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// ctxError reports the caller's context ending, wrapping its error.
func (c *core) ctxError(ctx context.Context, cl *call, err error) error {
	cause := err
	if !errors.Is(err, ctx.Err()) {
		cause = ctx.Err()
	}
	return &TransportError{Method: strings.ToUpper(cl.method), Path: c.path(cl), Err: cause}
}

func (c *core) apiError(cl *call, resp *response, retryAfter time.Duration) *APIError {
	e := newAPIError(strings.ToUpper(cl.method), c.path(cl), resp.status, resp.body, retryAfter)
	if resp.status >= 300 && resp.status < 400 {
		e.Message = "unexpected redirect (HTTP " + strconv.Itoa(resp.status) + ") to " + quote(resp.header.Get("Location")) +
			": redirects are not followed; check that BaseURL is the API origin, e.g. https://api.proofage.net"
	}
	return e
}

// send sends a request, retrying only where a repeat cannot duplicate work on the server:
//
//   - GET and HEAD: retried on 408, 429, 5xx, attempt timeouts and transport errors.
//   - A call that carries an Idempotency-Key: retried like a GET, and also on 409
//     IDEMPOTENCY_KEY_IN_PROGRESS (honouring Retry-After). Every attempt sends the same key.
//   - Any other call: retried on 429 and on transport errors raised before the request was
//     sent (DNS failure, connection refused or timed out). A 5xx, an attempt timeout or a
//     dropped connection may mean the server already acted, so those are returned.
//
// A non-GET answered 401 REPLAYED_REQUEST was never processed (two identical requests signed
// in the same second collide): it waits for the next whole second, is signed again and sent
// once more, whatever RetryAttempts says. A 401 TIMESTAMP_OUT_OF_RANGE teaches the client the
// server's clock and is resent once. Neither resend counts against RetryAttempts.
//
// Every attempt is stamped and signed anew. A 429 waits for its Retry-After when it is at
// most the cap (Config.RetryAfterCap, 60 s by default; a longer one is returned at once),
// else, without Retry-After, for the linear backoff, on every method. REAUTH_RATE_LIMITED
// is returned at once with no wait, as waiting does not clear it.
func (c *core) send(ctx context.Context, cl *call) (*response, error) {
	max := c.retryAttempts
	if max < 1 {
		max = 1
	}
	method := strings.ToUpper(cl.method)
	idempotent := cl.idemKey != "" || cl.isRead()
	var (
		replayResent, skewResent bool
		previousSecond           int64
		havePrevious             bool
	)

	for attempt := 0; attempt < max; attempt++ {
		isLast := attempt >= max-1
		backoff := c.retryDelay * time.Duration(attempt+1)
		if havePrevious && !cl.isRead() {
			// Every re-attempt of a non-GET request, whatever the reason, signs in a new second.
			if err := c.untilNewSecond(ctx, previousSecond); err != nil {
				return nil, c.ctxError(ctx, cl, err)
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, c.ctxError(ctx, cl, err)
		}
		ts := c.timestamp()
		previousSecond, _ = strconv.ParseInt(ts, 10, 64)
		havePrevious = true

		resp, err := c.attempt(ctx, cl, ts)
		if err != nil {
			if ctx.Err() != nil {
				return nil, c.ctxError(ctx, cl, err)
			}
			var perm *permanentError
			if errors.As(err, &perm) {
				return nil, &TransportError{Method: method, Path: c.path(cl), Err: perm.err}
			}
			if (idempotent || neverSent(err)) && !isLast {
				if serr := c.sleep(ctx, backoff); serr != nil {
					return nil, c.ctxError(ctx, cl, serr)
				}
				continue
			}
			return nil, &TransportError{Method: method, Path: c.path(cl), Err: err}
		}

		if resp.status >= 200 && resp.status < 300 {
			return resp, nil
		}

		parsed := parseErrorBody(resp.body)
		code := parsed.code()

		// Two different calls with byte-identical requests signed in the same second share a
		// signature, and the API refuses the second as a replay before processing it.
		if resp.status == http.StatusUnauthorized && !cl.isRead() && !replayResent && code == codeReplayedRequest {
			replayResent = true
			attempt--
			continue
		}
		// The host's clock is off by more than the API's window: learn the offset from the
		// answer's Date header and send once more with the corrected time.
		if !skewResent && c.learnClockOffset(resp.status, resp.header, resp.body) {
			skewResent = true
			attempt--
			continue
		}

		inProgress := cl.idemKey != "" && resp.status == http.StatusConflict && code == codeIdempotencyInProgress
		var (
			retryAfter    time.Duration
			hasRetryAfter bool
		)
		if resp.status == http.StatusTooManyRequests || inProgress {
			retryAfter, hasRetryAfter = c.retryAfter(resp.header)
		}

		if inProgress && !isLast && (!hasRetryAfter || retryAfter <= c.retryAfterCap && !outlastsDeadline(ctx, retryAfter)) {
			wait := backoff
			if hasRetryAfter {
				wait = retryAfter
			}
			if serr := c.sleep(ctx, wait); serr != nil {
				return nil, c.ctxError(ctx, cl, serr)
			}
			continue
		}

		retryableStatus := resp.status == http.StatusTooManyRequests
		if idempotent {
			retryableStatus = resp.status == http.StatusRequestTimeout || resp.status == http.StatusTooManyRequests ||
				resp.status >= 500 && resp.status < 600
		}
		if retryableStatus && !isLast && (resp.status != http.StatusTooManyRequests || c.retryable429(hasRetryAfter, retryAfter, code) && !(hasRetryAfter && outlastsDeadline(ctx, retryAfter))) {
			wait := backoff
			if hasRetryAfter {
				wait = retryAfter
			}
			if serr := c.sleep(ctx, wait); serr != nil {
				return nil, c.ctxError(ctx, cl, serr)
			}
			continue
		}

		var ra time.Duration
		if hasRetryAfter && code != codeReauthRateLimited {
			ra = retryAfter
		}
		return nil, c.apiError(cl, resp, ra)
	}
	// Unreachable: the last attempt always returns.
	return nil, &TransportError{Method: method, Path: c.path(cl), Err: errors.New("no attempt was made")}
}

// outlastsDeadline reports whether waiting d would run past the context's deadline. Such a
// wait is not started: sleeping into context.DeadlineExceeded would hide the answer that
// carries the wait the caller can act on.
func outlastsDeadline(ctx context.Context, d time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return ok && time.Now().Add(d).After(deadline)
}

// retryable429 says whether a 429 is worth repeating, on every method. One that names
// Retry-After is, when the wait is within the cap; one without it is, with the backoff. The
// exception is REAUTH_RATE_LIMITED, which clears over 24 hours: waiting seconds cannot help.
func (c *core) retryable429(hasRetryAfter bool, retryAfter time.Duration, code string) bool {
	if code == codeReauthRateLimited {
		return false
	}
	if hasRetryAfter {
		return retryAfter <= c.retryAfterCap
	}
	return true
}

// download fetches a binary endpoint without decoding or buffering the body. It never
// retries an HTTP status (a download usually runs from a queue whose own backoff owns the
// wait); only the clock-skew resend applies. Timeout bounds the wait for the response
// headers, and after them only ctx bounds the stream. The caller closes the result.
func (c *core) download(ctx context.Context, endpoint string) (io.ReadCloser, error) {
	cl := &call{method: http.MethodGet, endpoint: endpoint, accept: downloadAccept}
	method, path := http.MethodGet, c.path(cl)
	skewResent := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, c.ctxError(ctx, cl, err)
		}
		actx, cancel := context.WithCancel(ctx)
		var fired atomic.Bool
		timer := time.AfterFunc(c.timeout, func() { fired.Store(true); cancel() })
		req, err := c.newRequest(actx, cl, c.timestamp())
		if err != nil {
			timer.Stop()
			cancel()
			return nil, &TransportError{Method: method, Path: path, Err: err}
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			timer.Stop()
			cancel()
			if ctx.Err() != nil {
				return nil, c.ctxError(ctx, cl, err)
			}
			if fired.Load() {
				err = deadlineError{err}
			}
			return nil, &TransportError{Method: method, Path: path, Err: err}
		}
		if !timer.Stop() {
			// The timeout fired just as the headers arrived: the stream is already cut.
			resp.Body.Close()
			cancel()
			return nil, &TransportError{Method: method, Path: path, Err: context.DeadlineExceeded}
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return &cancelReadCloser{ReadCloser: resp.Body, cancel: cancel, method: method, path: path}, nil
		}

		// An error answer: read it under the same timeout, then decide.
		errTimer := time.AfterFunc(c.timeout, cancel)
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		errTimer.Stop()
		resp.Body.Close()
		cancel()
		if rerr != nil && ctx.Err() != nil {
			return nil, c.ctxError(ctx, cl, rerr)
		}
		// A body cut short by the timeout still carries the status; the error is built from it.
		out := &response{status: resp.StatusCode, header: resp.Header, body: body}
		if !skewResent && c.learnClockOffset(out.status, out.header, body) {
			skewResent = true
			continue
		}
		var ra time.Duration
		if d, ok := c.retryAfter(resp.Header); ok && resp.StatusCode == http.StatusTooManyRequests && parseErrorBody(body).code() != codeReauthRateLimited {
			ra = d
		}
		return nil, c.apiError(cl, out, ra)
	}
}

// deadlineError marks an error caused by the SDK's own per-attempt timeout, so it matches
// context.DeadlineExceeded as an attempt timeout does.
type deadlineError struct{ cause error }

func (e deadlineError) Error() string   { return e.cause.Error() }
func (e deadlineError) Timeout() bool   { return true }
func (e deadlineError) Unwrap() []error { return []error{context.DeadlineExceeded, e.cause} }

// cancelReadCloser cancels the request's context when the body is closed, and reports a
// failure of the stream (a reset, a cancelled context, a timeout) as a *TransportError that
// keeps the cause, like every other failure below HTTP.
type cancelReadCloser struct {
	io.ReadCloser
	cancel       context.CancelFunc
	method, path string
}

func (r *cancelReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		var te *TransportError
		if !errors.As(err, &te) {
			err = &TransportError{Method: r.method, Path: r.path, Err: err}
		}
	}
	return n, err
}

func (r *cancelReadCloser) Close() error {
	err := r.ReadCloser.Close()
	r.cancel()
	return err
}

// Do sends a signed JSON request and decodes the 2xx body into out. It is the call every
// typed method is built on, public so an integration can reach a field or an endpoint the
// SDK does not model yet and still have it signed, retried and reported like any other.
//
// endpoint is relative to /{version}/ (for example "verifications/{id}"); the caller escapes
// path segments. query is normalised and signed. body is encoded as JSON (HTML characters
// are not escaped), and nil or an empty object sends no body; a []byte or json.RawMessage
// is sent as given after a check that it is valid JSON. out, when not nil, receives the
// decoded body; with a nil out, a non-empty body must still be JSON.
//
// Retries, errors and WithIdempotencyKey behave as for the typed methods.
func (c *Client) Do(ctx context.Context, method, endpoint string, query map[string]string, body any, out any, opts ...RequestOption) error {
	return c.core.do(ctx, method, endpoint, query, body, out, applyOptions(opts))
}

func (c *core) do(ctx context.Context, method, endpoint string, query map[string]string, body any, out any, o requestOptions) error {
	if strings.TrimSpace(method) == "" {
		return &ConfigError{Field: "method", Message: "the HTTP method is required"}
	}
	endpoint = strings.TrimLeft(endpoint, "/")
	if err := checkEndpoint(endpoint); err != nil {
		return err
	}
	raw, err := encodeBody(body)
	if err != nil {
		return err
	}
	cl := &call{
		method:   method,
		endpoint: endpoint,
		query:    signature.QueryString(query),
		body:     raw,
		accept:   "application/json",
		idemKey:  o.idempotencyKey,
	}
	if len(raw) > 0 {
		cl.contentType = "application/json"
	}
	return c.run(ctx, cl, out)
}

// run sends the call and decodes the answer.
func (c *core) run(ctx context.Context, cl *call, out any) error {
	if cl.idemKey != "" && !validIdempotencyKey(cl.idemKey) {
		return &ConfigError{Field: "IdempotencyKey", Message: "must be 1 to 255 printable ASCII characters (no spaces)"}
	}
	resp, err := c.send(ctx, cl)
	if err != nil {
		return err
	}
	return c.decode(cl, resp, out)
}

func (c *core) unexpected(cl *call, resp *response, message string) *APIError {
	e := newAPIError(strings.ToUpper(cl.method), c.path(cl), resp.status, resp.body, 0)
	e.Message = message
	e.unexpected = true
	return e
}

func (c *core) decode(cl *call, resp *response, out any) error {
	trimmed := bytes.TrimSpace(resp.body)
	if len(trimmed) == 0 {
		if out != nil {
			return c.unexpected(cl, resp, "the API answered HTTP "+strconv.Itoa(resp.status)+" with an empty body where JSON was expected")
		}
		return nil
	}
	if !json.Valid(trimmed) {
		return c.unexpected(cl, resp, "expected a JSON response but got HTTP "+strconv.Itoa(resp.status)+" with a non-JSON body (Content-Type: "+
			quote(resp.header.Get("Content-Type"))+"). Check that BaseURL is the API origin, e.g. https://api.proofage.net")
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return c.unexpected(cl, resp, "the response does not decode: "+err.Error())
	}
	return nil
}

// encodeBody turns a request body into the bytes that are signed and sent. An empty
// object (or nil) sends no body, as the other SDKs do.
func encodeBody(body any) ([]byte, error) {
	var raw []byte
	switch b := body.(type) {
	case nil:
		return nil, nil
	case []byte:
		raw = b
		if len(raw) > 0 && !json.Valid(raw) {
			return nil, &ConfigError{Field: "body", Message: "the raw body is not valid JSON"}
		}
	case json.RawMessage:
		raw = b
		if len(raw) > 0 && !json.Valid(raw) {
			return nil, &ConfigError{Field: "body", Message: "the raw body is not valid JSON"}
		}
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(body); err != nil {
			return nil, &ConfigError{Field: "body", Message: "cannot encode as JSON: " + err.Error()}
		}
		raw = bytes.TrimRight(buf.Bytes(), "\n")
	}
	switch string(raw) {
	case "{}", "null":
		return nil, nil
	}
	return raw, nil
}

func decodeJSON(data []byte, v any) error { return json.Unmarshal(data, v) }

// checkEndpoint refuses an endpoint that would sign something other than what is sent: a
// query or fragment (pass the query separately, where it is normalised and signed), a
// backslash, a control character, or a dot segment ("." or "..", also percent-encoded),
// which a server or proxy would resolve to another path.
func checkEndpoint(endpoint string) error {
	if strings.ContainsAny(endpoint, "?#\\") {
		return &ConfigError{Field: "endpoint", Message: "must not contain ?, # or a backslash: pass the query as the query argument"}
	}
	for i := 0; i < len(endpoint); i++ {
		if endpoint[i] < 0x21 || endpoint[i] == 0x7F {
			return &ConfigError{Field: "endpoint", Message: "must not contain spaces or control characters: escape each path segment"}
		}
	}
	for _, seg := range strings.Split(endpoint, "/") {
		if isDotSegment(seg) {
			return &ConfigError{Field: "endpoint", Message: "must not contain a . or .. path segment"}
		}
	}
	// net/http re-encodes characters such as | " < > ^ { } ` and non-ASCII letters, so the
	// bytes sent would differ from the bytes signed. Refuse unless the endpoint is exactly
	// the form net/http sends.
	u, err := url.Parse("http://host/" + endpoint)
	if err != nil || u.EscapedPath() != "/"+endpoint {
		return &ConfigError{Field: "endpoint", Message: "is not in escaped path form: percent-encode each path segment (for example with url.PathEscape)"}
	}
	return nil
}

// isDotSegment reports whether a path segment is "." or "..", plain or percent-encoded.
func isDotSegment(seg string) bool {
	seg = strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", ".")
	return seg == "." || seg == ".."
}
