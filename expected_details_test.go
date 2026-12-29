package proofage

import (
	"context"
	"strings"
	"testing"
)

const expectedDetailsBlock = `{"result":"mismatch","fields":{"first_name":{"result":"match","expected":"Ada","document":"ADA"},"last_name":{"result":"mismatch","expected":"Smith","document":"LOVELACE"}}}`

func TestCreateSendsExpectedDetails(t *testing.T) {
	c, tr, _ := testClient(t, respond(201, createdJSON))

	created, err := c.Verifications.Create(context.Background(), CreateVerificationParams{
		ExpectedDetails: &ExpectedDetailsInput{FirstName: "Ada", LastName: "Smith", DateOfBirth: "1998-04-03"},
	})
	if err != nil || created.ExpectedDetails != nil {
		t.Fatalf("%v %+v", err, created)
	}
	body := string(tr.seen[0].Body)
	want := `{"expected_details":{"first_name":"Ada","last_name":"Smith","date_of_birth":"1998-04-03"}}`
	if body != want {
		t.Fatalf("body %s", body)
	}
}

func TestGetReadsExpectedDetailsAndTheReviewReason(t *testing.T) {
	json := strings.Replace(verificationJSON, `"status":"created","reason":null`,
		`"status":"review","reason":"expected_details.name.mismatch","expected_details":`+expectedDetailsBlock, 1)
	c, _, _ := testClient(t, respond(200, json))

	v, err := c.Verifications.Get(context.Background(), vid)
	if err != nil {
		t.Fatal(err)
	}
	d := v.ExpectedDetails
	if d == nil || d.Result == nil || *d.Result != ExpectedDetailsMismatch || *d.Fields["last_name"].Document != "LOVELACE" {
		t.Fatalf("%+v", d)
	}
	if info, ok := v.ReasonInfo(); !ok || info.Outcome != ReasonOutcomeReview || info.Scope != ReasonScopeExpectedDetails {
		t.Fatalf("%v %+v", ok, info)
	}
}

func TestWebhookCarriesExpectedDetails(t *testing.T) {
	event, err := ParseWebhookEvent([]byte(`{"verification_id":"v","status":"review","expected_details":` + expectedDetailsBlock + `}`))
	if err != nil {
		t.Fatal(err)
	}
	block, ok := event.ExpectedDetails.(map[string]any)
	if !ok || block["result"] != "mismatch" {
		t.Fatalf("%#v", event.ExpectedDetails)
	}
}
