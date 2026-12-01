package localapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"eunora.local/pc-auth/internal/protocol"
)

type mockSigner struct {
	key   *rsa.PrivateKey
	calls int
	mu    sync.Mutex
}

func (s *mockSigner) KeyID() string          { return strings.Repeat("A", 43) }
func (s *mockSigner) Identity() (any, error) { return map[string]string{"keyId": s.KeyID()}, nil }
func (s *mockSigner) SignDigest(d []byte) ([]byte, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, d)
}
func testHandler(t *testing.T) (*Handler, *mockSigner, string) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	s := &mockSigner{key: key}
	h := New(s, nil)
	now := time.Unix(1800000000, 0)
	h.now = func() time.Time { return now }
	c := protocol.Challenge{V: 1, Audience: protocol.Audience, Origin: protocol.AdminOrigin, UID: "test-admin", KeyID: s.KeyID(), DeviceEpoch: 1, TokenHash: strings.Repeat("0", 64), Method: "GET", Path: "/admin/members", BodyHash: strings.Repeat("0", 64), Nonce: strings.Repeat("B", 42) + "A", IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 60}
	b, _ := json.Marshal(c)
	return h, s, base64.RawURLEncoding.EncodeToString(b)
}
func newRequest(path, body string) *http.Request {
	r := httptest.NewRequest("POST", "http://"+protocol.Address+path, strings.NewReader(body))
	r.Host = protocol.Address
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("Origin", protocol.AdminOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Eunora-Local-Request", "1")
	return r
}
func TestBrowserBoundary(t *testing.T) {
	h, _, p := testHandler(t)
	cases := []struct {
		name, origin, host, remote, method, content, header, path string
		code                                                      int
	}{
		{"valid", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status", 200},
		{"evil-origin", "https://evil.example", protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status", 403},
		{"no-origin", "", protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status", 403},
		{"null-origin", "null", protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status", 403},
		{"dns-rebinding", protocol.AdminOrigin, "evil.example:32145", "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status", 403},
		{"remote-host", protocol.AdminOrigin, protocol.Address, "10.0.0.2:5000", "POST", "application/json", "1", "/v1/status", 403},
		{"simple-form", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "POST", "text/plain", "1", "/v1/status", 415},
		{"no-custom-header", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "POST", "application/json", "", "/v1/status", 405},
		{"get", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "GET", "application/json", "1", "/v1/status", 405},
		{"unknown-path", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/key-export", 404},
		{"query", protocol.AdminOrigin, protocol.Address, "127.0.0.1:5000", "POST", "application/json", "1", "/v1/status?x=1", 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://"+protocol.Address+tc.path, strings.NewReader("{}"))
			r.Host = tc.host
			r.RemoteAddr = tc.remote
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", tc.content)
			r.Header.Set("X-Eunora-Local-Request", tc.header)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if tc.code == 403 && w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("disallowed origin CORS")
			}
		})
	}
	// Verify actual signed bytes rather than only a successful HTTP status.
	body := fmt.Sprintf(`{"payload":%q}`, p)
	r := newRequest("/v1/sign", body)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var output struct{ Payload, Signature string }
	_ = json.Unmarshal(w.Body.Bytes(), &output)
	sig, e := base64.RawURLEncoding.DecodeString(output.Signature)
	if e != nil {
		t.Fatal(e)
	}
	_, digest, e := protocol.Validate(output.Payload, h.signer.KeyID(), h.now())
	if e != nil {
		t.Fatal(e)
	}
	if e = rsa.VerifyPKCS1v15(&h.signer.(*mockSigner).key.PublicKey, crypto.SHA256, digest[:], sig); e != nil {
		t.Fatal(e)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, newRequest("/v1/sign", body))
	if w.Code != 409 {
		t.Fatal("replay accepted")
	}
}

func TestConcurrentReplay(t *testing.T) {
	h, s, p := testHandler(t)
	var wg sync.WaitGroup
	results := make(chan int, 12)
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, newRequest("/v1/sign", fmt.Sprintf(`{"payload":%q}`, p)))
			results <- w.Code
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for code := range results {
		if code == 200 {
			ok++
		} else if code != 409 {
			t.Fatal(code)
		}
	}
	if ok != 1 || s.calls != 1 {
		t.Fatalf("signed %d accepted %d", s.calls, ok)
	}
}

func TestPreflightAndMalformed(t *testing.T) {
	h, s, _ := testHandler(t)
	r := newRequest("/v1/sign", "{}")
	r.Method = "OPTIONS"
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "content-type,x-eunora-local-request")
	r.Header.Set("Access-Control-Request-Private-Network", "true")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatal(w.Code)
	}
	for _, body := range []string{`{"payload":"bad"}`, `{"payload":"bad","privateKey":true}`, `{} {}`, strings.Repeat("A", 20000)} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, newRequest("/v1/sign", body))
		if w.Code == 200 {
			t.Fatal("malformed accepted")
		}
	}
	if s.calls != 0 {
		t.Fatal("malformed request reached signer")
	}
}
