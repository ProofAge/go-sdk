package proofage

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ProofAge/go-sdk/internal/genfacts"
)

type xProofAge struct {
	Reasons []struct {
		Code, Outcome, Scope string
	} `json:"reasons"`
	Statuses []struct {
		Value                           string
		Final, Filterable, Subscribable bool
	} `json:"statuses"`
}

func loadFacts(t *testing.T) xProofAge {
	t.Helper()
	raw, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Facts xProofAge `json:"x-proofage"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Facts
}

func TestGeneratedFactsAreCurrent(t *testing.T) {
	spec, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := genfacts.Generate(spec)
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile("facts_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if string(have) != string(want) {
		t.Fatal("facts_gen.go is not what go generate makes from the bundled openapi.json: run go generate .")
	}
}

func TestEveryPublishedReasonHasItsOutcomeAndScope(t *testing.T) {
	facts := loadFacts(t)
	if len(facts.Reasons) == 0 || len(reasonInfos) != len(facts.Reasons) {
		t.Fatalf("the spec publishes %d reasons, the SDK knows %d", len(facts.Reasons), len(reasonInfos))
	}
	for _, r := range facts.Reasons {
		info, ok := LookupReason(r.Code)
		if !ok || string(info.Code) != r.Code || string(info.Outcome) != r.Outcome || string(info.Scope) != r.Scope {
			t.Errorf("%s: got %+v, %v; spec says outcome %s, scope %s", r.Code, info, ok, r.Outcome, r.Scope)
		}
	}
}

func TestEveryStatusHasItsFlags(t *testing.T) {
	facts := loadFacts(t)
	var filterable, subscribable []VerificationStatus
	for _, s := range facts.Statuses {
		status := VerificationStatus(s.Value)
		if status.IsFinal() != s.Final {
			t.Errorf("%s: IsFinal = %v, spec says %v", s.Value, status.IsFinal(), s.Final)
		}
		if s.Filterable {
			filterable = append(filterable, status)
		}
		if s.Subscribable {
			subscribable = append(subscribable, status)
		}
	}
	if got := FilterableStatuses(); !reflect.DeepEqual(got, filterable) {
		t.Errorf("FilterableStatuses = %v, spec says %v", got, filterable)
	}
	if got := SubscribableStatuses(); !reflect.DeepEqual(got, subscribable) {
		t.Errorf("SubscribableStatuses = %v, spec says %v", got, subscribable)
	}
	// A new slice on every call: changing one never changes the next.
	FilterableStatuses()[0] = "tampered"
	if FilterableStatuses()[0] == "tampered" {
		t.Error("FilterableStatuses returns a shared slice")
	}
}

func TestStatusHelpersOnKnownAndUnknownValues(t *testing.T) {
	cases := []struct {
		status                        VerificationStatus
		final, approved, resubmission bool
	}{
		{StatusApproved, true, true, false},
		{StatusDeclined, true, false, false},
		{StatusResubmissionRequested, false, false, true},
		{StatusDocumentsRequired, false, false, false},
		{VerificationStatus("held_for_something_new"), false, false, false},
		{VerificationStatus(""), false, false, false},
	}
	for _, c := range cases {
		if c.status.IsFinal() != c.final || c.status.IsApproved() != c.approved || c.status.NeedsResubmission() != c.resubmission {
			t.Errorf("%q: IsFinal %v IsApproved %v NeedsResubmission %v", c.status, c.status.IsFinal(), c.status.IsApproved(), c.status.NeedsResubmission())
		}
	}
}

func TestReasonInfoOnKnownUnknownAndNilReasons(t *testing.T) {
	known := String("document.face.mismatch")
	info, ok := (&Verification{Reason: known}).ReasonInfo()
	if !ok || info != (ReasonInfo{Code: ReasonDocumentFaceMismatch, Outcome: ReasonOutcomeDeclined, Scope: ReasonScopeDocument}) {
		t.Errorf("known: %+v, %v", info, ok)
	}
	if info, ok := (&WebhookEvent{Reason: known}).ReasonInfo(); !ok || info.Code != ReasonDocumentFaceMismatch {
		t.Errorf("webhook event: %+v, %v", info, ok)
	}
	for name, v := range map[string]*Verification{
		"retired code": {Reason: String("document.quality.poor")},
		"future code":  {Reason: String("future.check.not_invented_yet")},
		"empty code":   {Reason: String("")},
		"nil reason":   {Status: StatusResubmissionRequested},
		"nil receiver": nil,
	} {
		if info, ok := v.ReasonInfo(); ok || info != (ReasonInfo{}) {
			t.Errorf("%s: %+v, %v", name, info, ok)
		}
	}
	for name, e := range map[string]*WebhookEvent{"nil reason": {}, "nil receiver": nil, "future": {Reason: String("future.check")}} {
		if _, ok := e.ReasonInfo(); ok {
			t.Errorf("%s: found", name)
		}
	}
	// The raw string stays untouched.
	v := &Verification{Reason: String("future.check.not_invented_yet")}
	v.ReasonInfo()
	if *v.Reason != "future.check.not_invented_yet" {
		t.Error("the reason string changed")
	}
}

func TestFiltersPassAnUnknownStatusThrough(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{"data":[],"next_cursor":null}`))
	if _, err := c.Verifications.List(context.Background(), ListVerificationsParams{Status: []VerificationStatus{"held_for_something_new", StatusApproved}}); err != nil {
		t.Fatal(err)
	}
	if uri := tr.Seen()[0].RequestURI; !strings.Contains(uri, "status=held_for_something_new%2Capproved") && !strings.Contains(uri, "status=held_for_something_new,approved") {
		t.Errorf("the status filter was changed: %s", uri)
	}

	c, tr, _ = testClient(t, respond(201, `{"id":"w1","url":"https://example.com/h","statuses":["held_for_something_new"],"include_document_data":false,"created_at":"2026-12-06T10:00:00+00:00"}`))
	_, err := c.WebhookSubscriptions.Create(context.Background(), CreateWebhookSubscriptionParams{
		URL: "https://example.com/h", Statuses: []VerificationStatus{"held_for_something_new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tr.Seen()[0].Body), `"statuses":["held_for_something_new"]`) {
		t.Errorf("the subscription statuses were changed: %s", tr.Seen()[0].Body)
	}
}
