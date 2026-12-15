package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
)

const testConfig = `
accounts:
  client-a-prod:
    roleArn: arn:aws:iam::123456789012:role/AgentRead
  long:
    roleArn: arn:aws:iam::111111111111:role/Reader
    durationSeconds: 3600
`

func jwt(sub string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + ".sig"
}

type fakeSTS struct {
	in  *sts.AssumeRoleWithWebIdentityInput
	out *sts.AssumeRoleWithWebIdentityOutput
	err error
}

func (f *fakeSTS) AssumeRoleWithWebIdentity(_ context.Context, in *sts.AssumeRoleWithWebIdentityInput, _ ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	f.in = in
	return f.out, f.err
}

func okOutput() *sts.AssumeRoleWithWebIdentityOutput {
	exp := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	return &sts.AssumeRoleWithWebIdentityOutput{
		Credentials: &types.Credentials{
			AccessKeyId:     aws.String("ASIAEXAMPLE"),
			SecretAccessKey: aws.String("secret"),
			SessionToken:    aws.String("session"),
			Expiration:      &exp,
		},
		SubjectFromWebIdentityToken: aws.String("actor/client-a/agent"),
	}
}

func serve(t *testing.T, f *fakeSTS, path, auth string) *httptest.ResponseRecorder {
	t.Helper()
	cfg, err := ParseConfig([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	New(f, cfg, time.Second).Handler().ServeHTTP(rec, req)
	return rec
}

func TestIssuesCredentials(t *testing.T) {
	f := &fakeSTS{out: okOutput()}
	token := jwt("actor/client-a/agent")
	rec := serve(t, f, "/v1/aws/client-a-prod", "Bearer "+token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var c Credentials
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	want := Credentials{1, "ASIAEXAMPLE", "secret", "session", "2026-12-15T02:00:00Z"}
	if c != want {
		t.Fatalf("credentials = %+v, want %+v", c, want)
	}
	if got := aws.ToString(f.in.RoleArn); got != "arn:aws:iam::123456789012:role/AgentRead" {
		t.Errorf("role = %s", got)
	}
	if got := aws.ToString(f.in.WebIdentityToken); got != token {
		t.Errorf("token not passed through")
	}
	if got := aws.ToString(f.in.RoleSessionName); got != "client-a.agent" {
		t.Errorf("session = %s", got)
	}
	if got := aws.ToInt32(f.in.DurationSeconds); got != DefaultDuration {
		t.Errorf("duration = %d", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("missing Cache-Control: no-store")
	}
}

func TestAccountDuration(t *testing.T) {
	f := &fakeSTS{out: okOutput()}
	serve(t, f, "/v1/aws/long", "Bearer "+jwt("actor/a/b"))
	if got := aws.ToInt32(f.in.DurationSeconds); got != 3600 {
		t.Errorf("duration = %d, want 3600", got)
	}
}

func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, path, auth string
		status           int
	}{
		{"unknown account", "/v1/aws/nope", "Bearer " + jwt("actor/a/b"), http.StatusNotFound},
		{"no header", "/v1/aws/client-a-prod", "", http.StatusUnauthorized},
		{"placeholder", "/v1/aws/client-a-prod", "Bearer placeholder", http.StatusUnauthorized},
		{"not bearer", "/v1/aws/client-a-prod", jwt("actor/a/b"), http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSTS{out: okOutput()}
			rec := serve(t, f, tc.path, tc.auth)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if f.in != nil {
				t.Fatal("STS was called")
			}
		})
	}
}

func TestMethod(t *testing.T) {
	cfg, _ := ParseConfig([]byte(testConfig))
	req := httptest.NewRequest(http.MethodPost, "/v1/aws/client-a-prod", nil)
	rec := httptest.NewRecorder()
	New(&fakeSTS{}, cfg, time.Second).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestSTSErrors(t *testing.T) {
	for code, status := range map[string]int{
		"AccessDenied":          http.StatusForbidden,
		"IDPRejectedClaim":      http.StatusForbidden,
		"InvalidIdentityToken":  http.StatusUnauthorized,
		"ExpiredTokenException": http.StatusUnauthorized,
		"IDPCommunicationError": http.StatusServiceUnavailable,
		"Throttling":            http.StatusServiceUnavailable,
		"Other":                 http.StatusBadGateway,
	} {
		f := &fakeSTS{err: &smithy.GenericAPIError{Code: code, Message: "m"}}
		rec := serve(t, f, "/v1/aws/client-a-prod", "Bearer "+jwt("actor/a/b"))
		if rec.Code != status {
			t.Errorf("%s: status = %d, want %d", code, rec.Code, status)
		}
		if strings.Contains(rec.Body.String(), "ASIA") {
			t.Errorf("%s: credentials in an error body", code)
		}
	}
}

func TestSessionName(t *testing.T) {
	long := strings.Repeat("x", 80)
	for sub, want := range map[string]string{
		"actor/client-a/agent": "client-a.agent",
		"actor/a/b c":               "a.b-c",
		"actor/ns/" + long:          ("ns." + long)[:64],
		"system:serviceaccount:x":   "substrate-actor",
		"":                          "substrate-actor",
	} {
		if got := sessionName(jwt(sub)); got != want {
			t.Errorf("sessionName(%q) = %q, want %q", sub, got, want)
		}
	}
	if got := sessionName("a.!!!.c"); got != "substrate-actor" {
		t.Errorf("undecodable payload: %q", got)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for name, y := range map[string]string{
		"empty":         `accounts: {}`,
		"unknown field": "accounts:\n  a:\n    roleArn: arn:aws:iam::111111111111:role/R\n    extra: 1\n",
		"bad name":      "accounts:\n  A_B:\n    roleArn: arn:aws:iam::111111111111:role/R\n",
		"bad arn":       "accounts:\n  a:\n    roleArn: arn:aws:iam::1:user/R\n",
		"short":         "accounts:\n  a:\n    roleArn: arn:aws:iam::111111111111:role/R\n    durationSeconds: 60\n",
	} {
		if _, err := ParseConfig([]byte(y)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
