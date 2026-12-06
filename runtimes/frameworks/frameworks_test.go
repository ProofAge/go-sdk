// Package frameworks checks the README's webhook recipes on the web frameworks Go services
// use: net/http, chi, gin and echo (all on net/http) and Fiber (on fasthttp). Each receiver
// is mounted exactly as the README shows and served on a real socket; the test then sends it
// a valid delivery, a tampered one, a stale one, one with a repeated signature header and an
// oversized one. It lives in its own module so the frameworks never reach the SDK's go.mod.
package frameworks

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	proofage "github.com/ProofAge/go-sdk"
	"github.com/ProofAge/go-sdk/signature"
	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

const (
	apiKey    = "pk_test_frameworks"
	secretKey = "sk_test_frameworks"
)

var body = []byte(`{"verification_id":"550e8400-e29b-41d4-a716-446655440000","status":"approved","timestamp":"2026-12-06T10:00:00+00:00"}`)

// received records what the receiver's handle function saw.
type received struct {
	mu     sync.Mutex
	events []*proofage.WebhookEvent
}

func (r *received) handle(_ context.Context, e *proofage.WebhookEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *received) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func options() proofage.WebhookOptions {
	return proofage.WebhookOptions{APIKey: apiKey, SecretKey: secretKey, MaxBodyBytes: 64 << 10}
}

type delivery struct {
	name       string
	body       []byte
	timestamp  int64
	sigBody    []byte
	repeatSig  bool
	wantStatus int
	wantEvent  bool
	netHTTP    bool // only meaningful for the net/http-based receivers
}

func deliveries() []delivery {
	now := time.Now().Unix()
	big := append([]byte(`{"status":"approved","pad":"`), bytes.Repeat([]byte("x"), 70<<10)...)
	big = append(big, []byte(`"}`)...)
	return []delivery{
		{name: "valid", body: body, timestamp: now, sigBody: body, wantStatus: 200, wantEvent: true},
		{name: "tampered", body: bytes.Replace(body, []byte("approved"), []byte("declined"), 1), timestamp: now, sigBody: body, wantStatus: 401},
		{name: "stale", body: body, timestamp: now - 301, sigBody: body, wantStatus: 401},
		{name: "repeated signature header", body: body, timestamp: now, sigBody: body, repeatSig: true, wantStatus: 401, netHTTP: true},
		{name: "oversized", body: big, timestamp: now, sigBody: big, wantStatus: 413, netHTTP: true},
	}
}

func send(t *testing.T, url string, d delivery) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(d.body))
	if err != nil {
		t.Fatal(err)
	}
	sig := signature.SignWebhook(d.sigBody, secretKey, d.timestamp)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HMAC-Signature", sig)
	if d.repeatSig {
		req.Header.Add("X-HMAC-Signature", sig)
	}
	req.Header.Set("X-Timestamp", strconv.FormatInt(d.timestamp, 10))
	req.Header.Set("X-Auth-Client", apiKey)
	req.Header.Set("X-ProofAge-Webhook-Delivery-Id", "delivery-"+strings.ReplaceAll(d.name, " ", "-"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func exercise(t *testing.T, url string, r *received, netHTTP bool) {
	t.Helper()
	for _, d := range deliveries() {
		if d.netHTTP && !netHTTP {
			continue
		}
		t.Run(d.name, func(t *testing.T) {
			before := r.count()
			if got := send(t, url, d); got != d.wantStatus {
				t.Fatalf("status %d, want %d", got, d.wantStatus)
			}
			gotEvent := r.count() > before
			if gotEvent != d.wantEvent {
				t.Fatalf("handler called: %v, want %v", gotEvent, d.wantEvent)
			}
			if d.wantEvent {
				e := r.events[len(r.events)-1]
				if e.Status != "approved" || e.DeliveryID != "delivery-valid" {
					t.Fatalf("event %+v", e)
				}
			}
		})
	}
}

func TestNetHTTP(t *testing.T) {
	var r received
	mux := http.NewServeMux()
	mux.Handle("POST /webhooks/proofage", proofage.WebhookHandler(r.handle, options()))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	exercise(t, srv.URL+"/webhooks/proofage", &r, true)
}

func TestChi(t *testing.T) {
	var r received
	router := chi.NewRouter()
	router.Method(http.MethodPost, "/webhooks/proofage", proofage.WebhookHandler(r.handle, options()))
	srv := httptest.NewServer(router)
	defer srv.Close()
	exercise(t, srv.URL+"/webhooks/proofage", &r, true)
}

func TestGin(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	var r received
	router := gin.New()
	router.POST("/webhooks/proofage", func(c *gin.Context) {
		event, err := proofage.VerifyWebhookRequest(c.Request, options())
		if err != nil {
			var we *proofage.WebhookError
			if errors.As(err, &we) {
				c.Status(we.HTTPStatus)
			} else {
				c.Status(http.StatusBadRequest)
			}
			return
		}
		_ = r.handle(c.Request.Context(), event)
		c.Status(http.StatusOK)
	})
	srv := httptest.NewServer(router)
	defer srv.Close()
	exercise(t, srv.URL+"/webhooks/proofage", &r, true)
}

func TestEcho(t *testing.T) {
	var r received
	e := echo.New()
	e.HideBanner = true
	e.POST("/webhooks/proofage", echo.WrapHandler(proofage.WebhookHandler(r.handle, options())))
	srv := httptest.NewServer(e)
	defer srv.Close()
	exercise(t, srv.URL+"/webhooks/proofage", &r, true)
}

func TestFiber(t *testing.T) {
	var r received
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Post("/webhooks/proofage", func(c *fiber.Ctx) error {
		body := c.Body()
		err := signature.VerifyWebhook(body,
			c.Get("X-HMAC-Signature"), c.Get("X-Timestamp"), c.Get("X-Auth-Client"),
			signature.WebhookOptions{APIKey: apiKey, SecretKey: secretKey})
		if err != nil {
			var we *signature.WebhookError
			if errors.As(err, &we) {
				return c.SendStatus(we.HTTPStatus)
			}
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		event, err := proofage.ParseWebhookEvent(body)
		if err != nil {
			return c.SendStatus(fiber.StatusBadRequest)
		}
		event.DeliveryID = c.Get("X-ProofAge-Webhook-Delivery-Id")
		_ = r.handle(c.UserContext(), event)
		return c.SendStatus(fiber.StatusOK)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln) }()
	defer app.Shutdown()
	exercise(t, "http://"+ln.Addr().String()+"/webhooks/proofage", &r, false)
}
