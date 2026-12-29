package authzkey //nolint:testpackage

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/ycauth"
)

var testKey = sync.OnceValues(func() (*rsa.PrivateKey, []byte) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	document, err := json.Marshal(keyDocument{ID: "key-id", ServiceAccountID: "service-account-id", PrivateKey: string(encoded)})
	if err != nil {
		panic(err)
	}
	return key, document
})

func TestSourceAcquire(t *testing.T) {
	t.Parallel()

	key, document := testKey()
	now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	expiresAt := now.Add(12 * time.Hour)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Accept") != "application/json" {
			t.Errorf("request = %s, Accept %q", request.Method, request.Header.Get("Accept"))
		}
		if got := request.Header.Get("User-Agent"); got != "application/1.0" {
			t.Errorf("User-Agent = %q", got)
		}
		var body tokenRequest
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}

		if err := verifyExchangeJWT(body.JWT, &key.PublicKey, now); err != nil {
			t.Errorf("verify JWT: %v", err)
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}

		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"iamToken":"iam-token","expiresAt":`+strconv.Quote(expiresAt.Format(time.RFC3339Nano))+`}`)
	}))
	defer server.Close()

	source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL), WithHTTPClient(server.Client()), WithUserAgent("application/1.0"))
	if err != nil {
		t.Fatalf("NewJSON() error = %v", err)
	}
	source.now = func() time.Time { return now }
	token, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}
	if token.Value != "iam-token" || !token.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("Acquire() = %v", token)
	}
}

// verifyExchangeJWT checks the wire format and signature independently of the JWT library.
func verifyExchangeJWT(signed string, key *rsa.PublicKey, now time.Time) error {
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		return errors.New("JWT must have three segments")
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode JWT signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		return fmt.Errorf("verify PS256 signature: %w", err)
	}

	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode JWT header: %w", err)
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}
	if err := json.Unmarshal(headerData, &header); err != nil {
		return fmt.Errorf("parse JWT header: %w", err)
	}
	if header.Algorithm != "PS256" || header.KeyID != "key-id" || header.Type != "JWT" {
		return fmt.Errorf("unexpected JWT header: %+v", header)
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode JWT claims: %w", err)
	}
	var claims struct {
		Issuer    string   `json:"iss"`
		Audience  []string `json:"aud"`
		IssuedAt  int64    `json:"iat"`
		NotBefore int64    `json:"nbf"`
		ExpiresAt int64    `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims.Issuer != "service-account-id" || len(claims.Audience) != 1 || claims.Audience[0] != tokenAudience {
		return fmt.Errorf("unexpected JWT issuer or audience: %+v", claims)
	}
	if claims.IssuedAt != now.Add(-clockSkew).Unix() || claims.NotBefore != claims.IssuedAt || claims.ExpiresAt != now.Add(jwtLifetime).Unix() {
		return fmt.Errorf("unexpected JWT timestamps: %+v", claims)
	}

	return nil
}

func TestSourceAcquireResponseValidation(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	responseCases := []struct {
		name      string
		body      string
		wantError string
	}{
		{name: "malformed JSON", body: `{`, wantError: "unexpected end of JSON input"},
		{name: "missing fields", body: `{}`, wantError: "token is empty"},
		{name: "expired", body: `{"iamToken":"token","expiresAt":` + strconv.Quote(now.Add(-time.Second).Format(time.RFC3339Nano)) + `}`, wantError: "token expired at"},
		{name: "oversized", body: strings.Repeat("x", int(maxResponseBodySize)+1), wantError: "JSON exceeds"},
		{name: "implausible lifetime", body: `{"iamToken":"token","expiresAt":` +
			strconv.Quote(now.Add(30*24*time.Hour).Format(time.RFC3339Nano)) + `}`, wantError: "exceeds the maximum lifetime"},
	}
	for _, testCase := range responseCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(writer, testCase.body)
			}))
			defer server.Close()

			source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL), WithHTTPClient(server.Client()))
			if err != nil {
				t.Fatalf("NewJSON() error = %v", err)
			}
			source.now = func() time.Time { return now }
			if _, err := source.Acquire(context.Background()); err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("Acquire() error = %v, want containing %q", err, testCase.wantError)
			}
		})
	}
}

func TestSourceAcquireAllowsMaximumLifetimeWithClockSkew(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	expiresAt := now.Add(maxTokenLifetime + maxExpirationClockSkew)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, `{"iamToken":"iam-token","expiresAt":`+strconv.Quote(expiresAt.Format(time.RFC3339Nano))+`}`)
	}))
	defer server.Close()

	source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("NewJSON() error = %v", err)
	}
	source.now = func() time.Time { return now }

	token, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}
	if token.Value != "iam-token" || !token.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("Acquire() = %v", token)
	}
}

func TestSourceAcquireRetriesInvalidSuccessfulResponse(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	expiresAt := now.Add(time.Hour)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			_, _ = io.WriteString(writer, `{}`)
			return
		}

		_, _ = io.WriteString(writer, `{"iamToken":"iam-token","expiresAt":`+strconv.Quote(expiresAt.Format(time.RFC3339Nano))+`}`)
	}))
	defer server.Close()

	source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("NewJSON() error = %v", err)
	}
	source.now = func() time.Time { return now }

	token, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}
	if token.Value != "iam-token" || !token.ExpiresAt.Equal(expiresAt) || requests.Load() != 2 {
		t.Fatalf("Acquire() = %v after %d requests", token, requests.Load())
	}
}

func TestSourceAcquireRejectsNilContext(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	source, err := NewJSON(bytes.NewReader(document))
	if err != nil {
		t.Fatalf("NewJSON() error = %v", err)
	}
	//nolint:staticcheck // Nil is intentional: this verifies defensive validation.
	if _, err := source.Acquire(nil); err == nil {
		t.Fatal("Acquire(nil) error = nil")
	}
}

func TestSourceAcquireRetriesTruncatedBodyOnlyOnce(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		writer.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(writer, `{"iamToken":`)
	}))
	defer server.Close()

	source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.Acquire(context.Background())
	if !errors.Is(err, io.ErrUnexpectedEOF) || token != (ycauth.Token{}) || requests.Load() != 2 {
		t.Fatalf("Acquire() = (%v, %v) after %d requests, want unexpected EOF after two attempts", token, err, requests.Load())
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (transport transportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	return transport(request)
}

func TestSourceAcquireStopsBeforeRetry(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	for _, wantErr := range []error{io.ErrClosedPipe, context.Canceled} {
		t.Run(wantErr.Error(), func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			requests := 0
			client := &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				requests++
				if errors.Is(wantErr, io.ErrClosedPipe) {
					return nil, io.ErrClosedPipe
				}
				cancel()
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{`))}, nil
			})}
			source, err := NewJSON(bytes.NewReader(document), WithHTTPClient(client))
			if err != nil {
				t.Fatal(err)
			}
			source.now = func() time.Time {
				if ctx.Err() != nil {
					t.Error("attempted to sign again after cancellation")
				}
				return time.Now()
			}
			if token, err := source.Acquire(ctx); !errors.Is(err, wantErr) || token != (ycauth.Token{}) || requests != 1 {
				t.Fatalf("Acquire() = (%v, %v) after %d requests, want %v after one request", token, err, requests, wantErr)
			}
		})
	}
}

func TestSourceAcquireAPIError(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		writer.Header().Set("Retry-After", "7")
		writer.Header().Set("X-Request-ID", "request-id")
		http.Error(writer, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	source, err := NewJSON(bytes.NewReader(document), WithEndpoint(server.URL))
	if err != nil {
		t.Fatalf("NewJSON() error = %v", err)
	}
	_, err = source.Acquire(context.Background())
	var apiErr *ycauth.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("Acquire() error = %v, want *APIError", err)
	}
	if !apiErr.Temporary() || apiErr.RetryAfter != 7*time.Second || apiErr.RequestID != "request-id" {
		t.Fatalf("APIError = %#v", apiErr)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1 because HTTP errors must use caller backoff", requests.Load())
	}
}

// keyDocumentWithout returns a valid authorized key with one identifier blanked.
func keyDocumentWithout(field string) []byte {
	_, encoded := testKey()

	var document keyDocument
	if err := json.Unmarshal(encoded, &document); err != nil {
		panic(err)
	}

	switch field {
	case "id":
		document.ID = ""
	case "service_account_id":
		document.ServiceAccountID = ""
	}

	data, err := json.Marshal(document)
	if err != nil {
		panic(err)
	}

	return data
}

func TestNewJSONValidation(t *testing.T) {
	t.Parallel()
	_, validDocument := testKey()

	invalidInputCases := []struct {
		name string
		data []byte
		opts []Option
	}{
		{name: "malformed", data: []byte("{")},
		{name: "missing fields", data: []byte(`{}`)},
		{name: "bad PEM", data: []byte(`{"id":"id","service_account_id":"sa","private_key":"bad"}`)},
		{name: "missing id", data: keyDocumentWithout("id")},
		{name: "missing service account", data: keyDocumentWithout("service_account_id")},
		{name: "oversized document", data: func() []byte {
			_, document := testKey()

			return append(append([]byte(nil), bytes.Repeat([]byte(" "), int(maxKeyDocumentSize))...), document...)
		}()},
		{name: "second document", data: append(append([]byte(nil), validDocument...), []byte(`{}`)...)},
		{name: "oversized valid document", data: append(append([]byte(nil), validDocument...),
			bytes.Repeat([]byte(" "), int(maxKeyDocumentSize))...)},
		{name: "bad endpoint", data: func() []byte { _, data := testKey(); return data }(), opts: []Option{WithEndpoint("relative")}},
	}
	for _, testCase := range invalidInputCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewJSON(bytes.NewReader(testCase.data), testCase.opts...); err == nil || strings.TrimSpace(err.Error()) == "" {
				t.Fatalf("NewJSON() error = %v", err)
			}
		})
	}
}

func TestNewJSONRejectsWeakRSAKey(t *testing.T) {
	t.Parallel()

	// #nosec G403 -- deliberately weak key verifies that NewJSON rejects it.
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	document, err := json.Marshal(keyDocument{ID: "key-id", ServiceAccountID: "service-account-id", PrivateKey: string(encoded)})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if _, err := NewJSON(bytes.NewReader(document)); err == nil || !strings.Contains(err.Error(), "at least 2048 bits") {
		t.Fatalf("NewJSON() error = %v, want weak-key error", err)
	}
}

func TestNewFile(t *testing.T) {
	t.Parallel()

	_, document := testKey()
	path := filepath.Join(t.TempDir(), "authorized-key.json")
	if err := os.WriteFile(path, document, 0o644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("os.Chmod() error = %v", err)
	}
	if _, err := NewFile(path); err != nil {
		t.Fatalf("NewFile() error = %v", err)
	}
	if _, err := NewFile(""); err == nil {
		t.Fatal("NewFile(empty) error = nil")
	}
	if _, err := NewFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("NewFile(missing) error = nil")
	}
}

func TestNewJSONAcceptsPKCS8RSAAndRejectsOtherPEMData(t *testing.T) {
	t.Parallel()

	key, _ := testKey()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() error = %v", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	document := func(privateKey []byte) []byte {
		data, err := json.Marshal(keyDocument{ID: "key-id", ServiceAccountID: "service-account-id", PrivateKey: string(privateKey)})
		if err != nil {
			t.Fatalf("json.Marshal() error = %v", err)
		}
		return data
	}
	if _, err := NewJSON(bytes.NewReader(document(encoded))); err != nil {
		t.Fatalf("NewJSON(PKCS8 RSA) error = %v", err)
	}
	if _, err := NewJSON(bytes.NewReader(document(append(encoded, []byte("unexpected")...)))); err == nil {
		t.Fatal("NewJSON(PEM with trailing data) error = nil")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey(EC) error = %v", err)
	}
	if _, err := NewJSON(bytes.NewReader(document(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8})))); err == nil {
		t.Fatal("NewJSON(EC key) error = nil")
	}
}

func TestAcquireSkipsSigningAfterCancellation(t *testing.T) {
	t.Parallel()
	_, document := testKey()
	for _, deadline := range []bool{false, true} {
		name := "canceled"
		if deadline {
			name = "deadline exceeded"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			source, err := NewJSON(bytes.NewReader(document))
			if err != nil {
				t.Fatal(err)
			}
			source.now = func() time.Time {
				t.Error("canceled acquisition reached JWT construction")
				return time.Now()
			}
			ctx, cancel := context.WithCancel(context.Background())
			wantErr := context.Canceled
			if deadline {
				cancel()
				ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				wantErr = context.DeadlineExceeded
			}
			defer cancel()
			if !deadline {
				cancel()
			}
			if token, err := source.Acquire(ctx); !errors.Is(err, wantErr) || token.Value != "" {
				t.Fatalf("Acquire() = (%v, %v), want %v", token, err, wantErr)
			}
		})
	}
}
