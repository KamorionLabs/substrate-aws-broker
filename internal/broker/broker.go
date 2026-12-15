// Package broker exchanges an Agent Substrate actor JWT for temporary AWS
// credentials (sts:AssumeRoleWithWebIdentity) and returns them in the format
// of the AWS SDKs' credential_process.
//
// The broker holds no secret. The actor never holds its JWT: it sends a
// placeholder Authorization header, and Substrate's egress gateway replaces
// it with a JWT minted for that actor (an actorJwt entry of the actor's
// EgressPolicy). STS verifies the JWT against the issuer's public keys, and
// the role's trust policy decides which actors may assume it. The broker
// only translates, so it neither verifies nor caches anything: a cache keyed
// on a claim it has not verified would hand one actor's credentials to
// another.
package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// STS is the part of the STS client the broker uses.
type STS interface {
	AssumeRoleWithWebIdentity(ctx context.Context, in *sts.AssumeRoleWithWebIdentityInput, opts ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error)
}

// Broker serves GET /v1/aws/{account}.
type Broker struct {
	sts     STS
	cfg     *Config
	timeout time.Duration
}

// New returns a broker; timeout bounds one STS call.
func New(client STS, cfg *Config, timeout time.Duration) *Broker {
	return &Broker{sts: client, cfg: cfg, timeout: timeout}
}

// Handler routes the broker's endpoints.
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/aws/{account}", b.credentials)
	return mux
}

// Credentials is the credential_process output, version 1.
type Credentials struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

func (b *Broker) credentials(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("account")
	account, ok := b.cfg.Accounts[name]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown account "+quote(name))
		return
	}
	token, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		// The gateway injects the JWT only for a host the actor's egress
		// policy names with an actorJwt entry on the Authorization header.
		writeError(w, http.StatusUnauthorized, "no actor JWT: the egress gateway did not inject one; check the actor's egress policy")
		return
	}
	session := sessionName(token)
	log := slog.With(slog.String("account", name), slog.String("role", account.RoleARN), slog.String("session", session))

	ctx, cancel := context.WithTimeout(r.Context(), b.timeout)
	defer cancel()
	out, err := b.sts.AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(account.RoleARN),
		RoleSessionName:  aws.String(session),
		WebIdentityToken: aws.String(token),
		DurationSeconds:  aws.Int32(account.DurationSeconds),
	})
	if err != nil {
		code, status, msg := stsError(ctx, err)
		log.Warn("denied", slog.String("code", code), slog.Int("status", status), slog.String("err", err.Error()))
		writeError(w, status, msg)
		return
	}
	c := out.Credentials
	if c == nil || c.AccessKeyId == nil || c.SecretAccessKey == nil || c.SessionToken == nil || c.Expiration == nil {
		log.Error("STS returned no credentials")
		writeError(w, http.StatusBadGateway, "STS returned no credentials")
		return
	}
	// The subject STS verified, unlike the session name.
	log.Info("issued", slog.String("subject", aws.ToString(out.SubjectFromWebIdentityToken)),
		slog.Time("expiration", *c.Expiration))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(Credentials{
		Version:         1,
		AccessKeyID:     *c.AccessKeyId,
		SecretAccessKey: *c.SecretAccessKey,
		SessionToken:    *c.SessionToken,
		Expiration:      c.Expiration.UTC().Format(time.RFC3339),
	})
}

// bearer returns the token of a "Bearer <JWT>" header. A value that is not
// shaped like a JWT is the actor's own placeholder: nothing was injected.
func bearer(h string) (string, bool) {
	t, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || strings.Count(t, ".") != 2 || len(t) > 8192 {
		return "", false
	}
	return t, true
}

var sessionUnsafe = regexp.MustCompile(`[^\w+=,.@-]`)

// sessionName names the STS session after the actor, for CloudTrail:
// "actor/<atespace>/<name>" becomes "<atespace>.<name>". The claim is read
// unverified, for naming only; STS rejects a forged token anyway.
func sessionName(token string) string {
	const fallback = "substrate-actor"
	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fallback
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return fallback
	}
	rest, ok := strings.CutPrefix(claims.Sub, "actor/")
	if !ok || rest == "" {
		return fallback
	}
	s := sessionUnsafe.ReplaceAllString(strings.ReplaceAll(rest, "/", "."), "-")
	if len(s) < 2 {
		return fallback
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// stsError maps an STS error to an HTTP status and a message for the actor.
func stsError(ctx context.Context, err error) (code string, status int, msg string) {
	if ctx.Err() != nil {
		return "Timeout", http.StatusGatewayTimeout, "STS did not answer in time"
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return "Unknown", http.StatusBadGateway, "STS call failed"
	}
	code = apiErr.ErrorCode()
	switch code {
	case "AccessDenied", "IDPRejectedClaim":
		return code, http.StatusForbidden, "this actor may not assume the account's role (its trust policy)"
	case "InvalidIdentityToken", "ExpiredTokenException", "ExpiredToken":
		return code, http.StatusUnauthorized, "STS rejected the actor JWT: " + code
	case "IDPCommunicationError", "Throttling", "ThrottlingException", "RequestLimitExceeded":
		return code, http.StatusServiceUnavailable, "STS is unavailable, retry: " + code
	default:
		return code, http.StatusBadGateway, "STS call failed: " + code
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return `"` + sessionUnsafe.ReplaceAllString(s, "?") + `"`
}
