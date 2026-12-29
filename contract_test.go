package proofage

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The contract test keeps the SDK honest against the bundled openapi.json (synced from
// docs.proofage.net with `go run ./internal/cmd/syncspec`) and against AGENTS.md. It is
// the Go port of the Python SDK's tests/test_api_contract.py.

type specDoc = map[string]any

func loadSpec(t *testing.T) specDoc {
	t.Helper()
	raw, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var s specDoc
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func dig(v any, keys ...string) any {
	for _, k := range keys {
		m := asMap(v)
		if m == nil {
			return nil
		}
		v = m[k]
	}
	return v
}

// resolve follows a $ref into components.
func resolve(spec specDoc, node any) map[string]any {
	m := asMap(node)
	if m == nil {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok {
		name := ref[strings.LastIndex(ref, "/")+1:]
		return asMap(dig(spec, "components", "schemas", name))
	}
	return m
}

// schemaProperties returns the top-level property names, resolving $ref and merging allOf/anyOf/oneOf.
func schemaProperties(spec specDoc, node any) []string {
	set := map[string]bool{}
	var walk func(n any)
	walk = func(n any) {
		m := resolve(spec, n)
		if m == nil {
			return
		}
		for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
			for _, sub := range asSlice(m[comb]) {
				walk(sub)
			}
		}
		for name := range asMap(m["properties"]) {
			set[name] = true
		}
	}
	walk(node)
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

type operation struct {
	method, path string
	// service and call name the Go method, e.g. "Verifications" and "Create".
	service, call string
	// request names the params struct the method takes ("" for none); requestKind is the tag
	// the properties are read from: "json" or "form" (multipart).
	request     any
	requestTag  string
	requestAdds []string // properties the struct has no tag for (the multipart file)
	response    any
	status      string
	query       any
	errorOnly   bool
}

func operations() map[string]operation {
	return map[string]operation{
		"workspace.get":     {method: "GET", path: "/workspace", service: "Workspace", call: "Get", response: WorkspaceInfo{}},
		"workspace.consent": {method: "GET", path: "/consent", service: "Workspace", call: "Consent", response: ConsentInfo{}},
		"verifications.create": {method: "POST", path: "/verifications", service: "Verifications", call: "Create",
			request: CreateVerificationParams{}, requestTag: "json", response: CreatedVerification{}, status: "201"},
		"verifications.list": {method: "GET", path: "/verifications", service: "Verifications", call: "List",
			query: ListVerificationsParams{}, response: VerificationList{}},
		"verifications.all": {method: "GET", path: "/verifications", service: "Verifications", call: "All",
			query: ListVerificationsParams{}, response: VerificationList{}},
		"verifications.get": {method: "GET", path: "/verifications/{verification}", service: "Verifications", call: "Get", response: Verification{}},
		"verifications.accept_consent": {method: "POST", path: "/verifications/{verification}/consent", service: "Verifications", call: "AcceptConsent",
			request: AcceptConsentParams{}, requestTag: "json", response: AcceptConsentResult{}},
		"verifications.upload_media": {method: "POST", path: "/verifications/{verification}/media", service: "Verifications", call: "UploadMedia",
			request: UploadMediaParams{}, requestTag: "form", errorOnly: true},
		"verifications.submit": {method: "POST", path: "/verifications/{verification}/submit", service: "Verifications", call: "Submit", errorOnly: true},
		"verifications.document": {method: "GET", path: "/verifications/{verification}/document", service: "Verifications", call: "Document",
			response: VerificationDocument{}},
		"verifications.download_media":    {method: "GET", path: "/verifications/{verification}/media/{media}", service: "Verifications", call: "DownloadMedia"},
		"verifications.download_media_to": {method: "GET", path: "/verifications/{verification}/media/{media}", service: "Verifications", call: "DownloadMediaTo"},
		"verifications.estimation": {method: "GET", path: "/verifications/{verification}/estimation", service: "Verifications", call: "Estimation",
			response: AgeEstimation{}},
		"verifications.block_face": {method: "POST", path: "/verifications/{verification}/blocked-face", service: "Verifications", call: "BlockFace",
			request: BlockFaceParams{}, requestTag: "json", errorOnly: true},
		"verifications.erase_personal_data": {method: "DELETE", path: "/verifications/{verification}/personal-data", service: "Verifications", call: "ErasePersonalData",
			request: ErasePersonalDataParams{}, requestTag: "json", response: Verification{}},
		"verifications.set_test_outcome": {method: "POST", path: "/verifications/{verification}/test-outcome", service: "Verifications", call: "SetTestOutcome",
			request: SetTestOutcomeParams{}, requestTag: "json", response: Verification{}},
		"webhook_subscriptions.create": {method: "POST", path: "/webhook-subscriptions", service: "WebhookSubscriptions", call: "Create",
			request: CreateWebhookSubscriptionParams{}, requestTag: "json", response: WebhookSubscription{}, status: "201"},
		"webhook_subscriptions.list":   {method: "GET", path: "/webhook-subscriptions", service: "WebhookSubscriptions", call: "List", response: WebhookSubscriptionList{}},
		"webhook_subscriptions.delete": {method: "DELETE", path: "/webhook-subscriptions/{subscription}", service: "WebhookSubscriptions", call: "Delete"},
	}
}

// tagNames returns the names in a struct's tags (json or form or query), flattening
// embedded structs and skipping "-" and untagged fields.
func tagNames(typ reflect.Type, tag string) []string {
	var names []string
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.Anonymous && f.Type.Kind() == reflect.Struct && f.Tag.Get(tag) == "" {
				walk(f.Type)
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get(tag), ",")
			if name == "" || name == "-" {
				continue
			}
			names = append(names, name)
		}
	}
	walk(typ)
	sort.Strings(names)
	return names
}

func serviceType(t *testing.T, service string) reflect.Type {
	t.Helper()
	typ := reflect.TypeOf(Client{})
	f, ok := typ.FieldByName(service)
	if !ok {
		t.Fatalf("Client has no %s service", service)
	}
	return f.Type
}

func serviceMethod(t *testing.T, op operation) reflect.Method {
	t.Helper()
	m, ok := serviceType(t, op.service).MethodByName(op.call)
	if !ok {
		t.Fatalf("%s has no method %s", op.service, op.call)
	}
	return m
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func TestContractEveryOperationExistsInTheSpecAndIsCovered(t *testing.T) {
	spec := loadSpec(t)
	ops := operations()
	mapped := map[string]bool{}
	for name, op := range ops {
		if dig(spec, "paths", op.path, strings.ToLower(op.method)) == nil {
			t.Errorf("%s: %s %s is not in the spec", name, op.method, op.path)
		}
		mapped[op.method+" "+op.path] = true
		serviceMethod(t, op) // the method exists
	}
	count := 0
	for path, methods := range asMap(spec["paths"]) {
		for verb := range asMap(methods) {
			if verb == "parameters" {
				continue
			}
			count++
			if !mapped[strings.ToUpper(verb)+" "+path] {
				t.Errorf("no SDK method covers %s %s", strings.ToUpper(verb), path)
			}
		}
	}
	if count != 17 {
		t.Errorf("the spec has %d operations, the SDK was written for 17: review the new ones", count)
	}
}

func TestContractServiceSurfaceHasNoUnmappedMethods(t *testing.T) {
	known := map[string]bool{}
	for _, op := range operations() {
		known[op.service+"."+op.call] = true
	}
	for _, service := range []string{"Workspace", "Verifications", "WebhookSubscriptions"} {
		typ := serviceType(t, service)
		for i := 0; i < typ.NumMethod(); i++ {
			if name := service + "." + typ.Method(i).Name; !known[name] {
				t.Errorf("%s is not in the contract table", name)
			}
		}
	}
}

func TestContractRequestFieldsMatchTheSpec(t *testing.T) {
	spec := loadSpec(t)
	for name, op := range operations() {
		if op.request == nil {
			continue
		}
		content := asMap(dig(spec, "paths", op.path, strings.ToLower(op.method), "requestBody", "content"))
		schema := dig(content, "application/json", "schema")
		if schema == nil {
			schema = dig(content, "multipart/form-data", "schema")
		}
		want := schemaProperties(spec, schema)
		got := tagNames(reflect.TypeOf(op.request), op.requestTag)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: request %s tags %v, spec %v", name, op.requestTag, got, want)
		}
		// The method takes the params struct.
		m := serviceMethod(t, op)
		found := false
		for i := 0; i < m.Type.NumIn(); i++ {
			if m.Type.In(i) == reflect.TypeOf(op.request) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s does not take %T", name, op.request)
		}
	}
}

func TestContractQueryParametersMatchTheSpec(t *testing.T) {
	spec := loadSpec(t)
	for name, op := range operations() {
		var want []string
		for _, p := range asSlice(dig(spec, "paths", op.path, strings.ToLower(op.method), "parameters")) {
			if dig(p, "in") == "query" {
				want = append(want, dig(p, "name").(string))
			}
		}
		sort.Strings(want)
		var got []string
		if op.query != nil {
			got = tagNames(reflect.TypeOf(op.query), "query")
		}
		if len(got) != len(want) || (len(got) > 0 && !reflect.DeepEqual(got, want)) {
			t.Errorf("%s: query fields %v, spec %v", name, got, want)
		}
	}
}

func responseProperties(spec specDoc, op operation) []string {
	responses := asMap(dig(spec, "paths", op.path, strings.ToLower(op.method), "responses"))
	for code, r := range responses {
		if !strings.HasPrefix(code, "2") || (op.status != "" && code != op.status) {
			continue
		}
		if schema := dig(r, "content", "application/json", "schema"); schema != nil {
			return schemaProperties(spec, schema)
		}
	}
	return nil
}

func TestContractResponseStructsMatchTheSpecWhereItDescribesThem(t *testing.T) {
	spec := loadSpec(t)
	var checked []string
	for name, op := range operations() {
		props := responseProperties(spec, op)
		if len(props) == 0 || op.response == nil {
			continue
		}
		got := tagNames(reflect.TypeOf(op.response), "json")
		if name == "verifications.create" || name == "verifications.erase_personal_data" {
			// Create and erase do not return the expected details; Verification carries the field for Get.
			got = slices.DeleteFunc(got, func(f string) bool { return f == "expected_details" })
		}
		if !reflect.DeepEqual(got, props) {
			t.Errorf("%s: response fields %v, spec %v", name, got, props)
		}
		checked = append(checked, name)
	}
	sort.Strings(checked)
	want := []string{
		"verifications.accept_consent", "verifications.all", "verifications.create", "verifications.document", "verifications.erase_personal_data",
		"verifications.estimation", "verifications.get", "verifications.list", "verifications.set_test_outcome",
		"webhook_subscriptions.create", "webhook_subscriptions.list", "workspace.consent", "workspace.get",
	}
	if !reflect.DeepEqual(checked, want) {
		t.Fatalf("the spec describes responses for %v, expected %v: it started or stopped describing one", checked, want)
	}
}

func TestContractWebhookEventMatchesTheWebhookSchema(t *testing.T) {
	spec := loadSpec(t)
	schema := dig(spec, "webhooks", "verificationDecision", "post", "requestBody", "content", "application/json", "schema")
	want := schemaProperties(spec, schema)
	if got := tagNames(reflect.TypeOf(WebhookEvent{}), "json"); !reflect.DeepEqual(got, want) {
		t.Fatalf("WebhookEvent fields %v, spec %v", got, want)
	}
	fields := []string{"reference_verification_id", "reference_verified_at"}
	if got := tagNames(reflect.TypeOf(Reauth{}), "json"); !reflect.DeepEqual(got, fields) {
		t.Fatalf("Reauth %v", got)
	}
	reauth := sortedCopy(schemaProperties(spec, dig(schema, "properties", "reauth")))
	if !reflect.DeepEqual(reauth, fields) {
		t.Fatalf("webhook reauth block %v", reauth)
	}
}

func TestContractMethodsReturningOnlyAnErrorHaveNoJSONBody(t *testing.T) {
	spec := loadSpec(t)
	// The calls whose 2xx the spec declares without JSON content.
	for _, name := range []string{"verifications.upload_media", "verifications.submit", "verifications.block_face"} {
		op := operations()[name]
		for code, r := range asMap(dig(spec, "paths", op.path, strings.ToLower(op.method), "responses")) {
			if strings.HasPrefix(code, "2") && asMap(dig(r, "content"))["application/json"] != nil {
				t.Errorf("%s %s declares JSON", name, code)
			}
		}
	}
	// Methods that return only an error: exactly these, plus the subscription delete (the
	// spec declares its 204 with application/json) and the download-to-file call.
	want := map[string]bool{
		"verifications.upload_media": true, "verifications.submit": true, "verifications.block_face": true,
		"webhook_subscriptions.delete": true, "verifications.download_media_to": true,
	}
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	for name, op := range operations() {
		m := serviceMethod(t, op)
		onlyError := m.Type.NumOut() == 1 && m.Type.Out(0) == errorType
		if onlyError != want[name] {
			t.Errorf("%s: returns only an error = %v, expected %v", name, onlyError, want[name])
		}
		if op.errorOnly && !onlyError {
			t.Errorf("%s is marked error-only", name)
		}
	}
}

func TestContractAgentsMDDocumentsEveryEndpoint(t *testing.T) {
	raw, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, op := range operations() {
		if strings.HasSuffix(name, "_to") {
			continue
		}
		if heading := "### " + op.method + " " + op.path + " "; !strings.Contains(string(raw), heading) {
			t.Errorf("AGENTS.md has no section %q", heading)
		}
	}
}

func enumValues(spec specDoc, node any) []string {
	m := resolve(spec, node)
	var out []string
	for _, v := range asSlice(m["enum"]) {
		out = append(out, v.(string))
	}
	for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
		for _, sub := range asSlice(m[comb]) {
			out = append(out, enumValues(spec, sub)...)
		}
	}
	if items := m["items"]; items != nil {
		out = append(out, enumValues(spec, items)...)
	}
	sort.Strings(out)
	return out
}

func requestSchema(spec specDoc, path, method string) map[string]any {
	return resolve(spec, dig(spec, "paths", path, method, "requestBody", "content", "application/json", "schema"))
}

func strs[T ~string](in ...T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	sort.Strings(out)
	return out
}

func TestContractEnumsMatchTheSpec(t *testing.T) {
	spec := loadSpec(t)
	block := dig(requestSchema(spec, "/verifications/{verification}/blocked-face", "post"), "properties", "reason_code")
	if got, want := enumValues(spec, block), strs(BlockPresentationAttack, BlockFraudulentDocument, BlockScamOrAbuse, BlockUnderage, BlockOther); !reflect.DeepEqual(got, want) {
		t.Errorf("block-face reason codes %v, constants %v", got, want)
	}
	erase := dig(requestSchema(spec, "/verifications/{verification}/personal-data", "delete"), "properties", "reason_code")
	if got, want := enumValues(spec, erase), strs(ErasureDataSubjectRequest, ErasureCustomerRequest, ErasureRetentionPolicy, ErasureTestData, ErasureOther); !reflect.DeepEqual(got, want) {
		t.Errorf("erasure reason codes %v, constants %v", got, want)
	}
	outcome := dig(requestSchema(spec, "/verifications/{verification}/test-outcome", "post"), "properties", "status")
	if got, want := enumValues(spec, outcome), strs(OutcomeApproved, OutcomeDeclined, OutcomeReview, OutcomeResubmissionRequested); !reflect.DeepEqual(got, want) {
		t.Errorf("test outcomes %v, constants %v", got, want)
	}
	testDocument := dig(requestSchema(spec, "/verifications/{verification}/test-outcome", "post"), "properties", "document")
	if got, want := tagNames(reflect.TypeOf(TestDocument{}), "json"), schemaProperties(spec, testDocument); !reflect.DeepEqual(got, want) {
		t.Errorf("TestDocument tags %v, spec %v", got, want)
	}
	// The spec lists null among the values; the SDK leaves an empty field out instead.
	for field, want := range map[string][]string{
		"type":   strs(DocumentID, DocumentDriverLicense, DocumentPassport, DocumentResidencePermit, DocumentOther),
		"gender": strs(GenderFemale, GenderMale, GenderUnspecified),
	} {
		var got []string
		for _, v := range asSlice(dig(testDocument, "properties", field, "enum")) {
			if s, ok := v.(string); ok {
				got = append(got, s)
			}
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("test document %s %v, constants %v", field, got, want)
		}
	}
	upload := resolve(spec, dig(spec, "paths", "/verifications/{verification}/media", "post", "requestBody", "content", "multipart/form-data", "schema"))
	for field, want := range map[string][]string{
		"type":     strs(MediaSelfie, MediaDocument),
		"side":     strs(SideFront, SideBack),
		"document": strs(DocumentID, DocumentDriverLicense, DocumentPassport, DocumentResidencePermit),
	} {
		if got := enumValues(spec, dig(upload, "properties", field)); !reflect.DeepEqual(got, want) {
			t.Errorf("upload %s %v, constants %v", field, got, want)
		}
	}
}

func TestContractSubscriptionAndListStatuses(t *testing.T) {
	spec := loadSpec(t)
	facts := loadFacts(t)
	known := map[string]bool{}
	for _, s := range facts.Statuses {
		known[s.Value] = true
	}
	statuses := dig(requestSchema(spec, "/webhook-subscriptions", "post"), "properties", "statuses")
	enum := append([]string(nil), enumValues(spec, statuses)...)
	sort.Strings(enum)
	var subscribable []string
	for _, s := range SubscribableStatuses() {
		subscribable = append(subscribable, string(s))
	}
	sort.Strings(subscribable)
	if !reflect.DeepEqual(enum, subscribable) {
		t.Errorf("the subscription's statuses enum is %v, SubscribableStatuses() is %v", enum, subscribable)
	}

	var description string
	for _, p := range asSlice(dig(spec, "paths", "/verifications", "get", "parameters")) {
		if dig(p, "name") == "status" {
			description, _ = dig(p, "description").(string)
		}
	}
	// The first sentence lists the values the filter takes; a later one may name a status
	// that is listed but cannot be filtered on.
	sentence, _, _ := strings.Cut(description, ". ")
	var named []string
	for _, part := range strings.Split(sentence, "`")[1:] {
		if known[part] {
			named = append(named, part)
		}
	}
	var filterable []string
	for _, s := range FilterableStatuses() {
		filterable = append(filterable, string(s))
	}
	sort.Strings(named)
	sort.Strings(filterable)
	if !reflect.DeepEqual(named, filterable) {
		t.Errorf("the status filter's description names %v, FilterableStatuses() is %v", named, filterable)
	}
}

func TestContractIdempotencyKeyIsAHeaderOfExactlyTheTwoCreates(t *testing.T) {
	spec := loadSpec(t)
	keyed := map[string]bool{}
	for path, methods := range asMap(spec["paths"]) {
		for verb, op := range asMap(methods) {
			if verb == "parameters" {
				continue
			}
			for _, p := range asSlice(dig(op, "parameters")) {
				if dig(p, "in") == "header" && dig(p, "name") == "Idempotency-Key" {
					keyed[strings.ToUpper(verb)+" "+path] = true
				}
			}
		}
	}
	want := map[string]bool{"POST /verifications": true, "POST /webhook-subscriptions": true}
	if !reflect.DeepEqual(keyed, want) {
		t.Fatalf("Idempotency-Key headers: %v", keyed)
	}
	for name, op := range operations() {
		m := serviceMethod(t, op)
		variadicOptions := m.Type.IsVariadic() && m.Type.In(m.Type.NumIn()-1) == reflect.TypeOf([]RequestOption(nil))
		if variadicOptions != keyed[op.method+" "+op.path] {
			t.Errorf("%s: takes ...RequestOption = %v, spec says keyed = %v", name, variadicOptions, keyed[op.method+" "+op.path])
		}
	}
}

func TestContractCreateRefusalsAreDocumentedByTheSpec(t *testing.T) {
	spec := loadSpec(t)
	responses := asMap(dig(spec, "paths", "/verifications", "post", "responses"))
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if !strings.Contains(enc(responses["401"]), "MISSING_SIGNATURE") ||
		!strings.Contains(enc(responses["404"]), "REFERENCE_VERIFICATION_NOT_FOUND") ||
		!strings.Contains(enc(responses["429"]), "REAUTH_RATE_LIMITED") {
		t.Fatal("the re-verification refusals changed in the spec: review CreateVerificationParams.ReferenceVerificationID")
	}
	for _, code := range []string{"REFERENCE_NOT_APPROVED", "REFERENCE_NOT_SUPPORTED", "REFERENCE_UNAVAILABLE"} {
		if !strings.Contains(enc(responses["422"]), code) {
			t.Errorf("422 no longer documents %s", code)
		}
	}
}

func TestContractClientMethodsSurfaceIsUsable(t *testing.T) {
	// A compile-time and reflection check that the exported surface carries a context first.
	for name, op := range operations() {
		m := serviceMethod(t, op)
		if m.Type.NumIn() < 2 || m.Type.In(1) != reflect.TypeOf((*context.Context)(nil)).Elem() {
			t.Errorf("%s does not take a context first", name)
		}
	}
}
