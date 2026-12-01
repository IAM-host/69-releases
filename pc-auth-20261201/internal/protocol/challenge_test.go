package protocol

import (
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture() Challenge {
	return Challenge{1, Audience, AdminOrigin, "test-admin", strings.Repeat("A", 43), 1, strings.Repeat("0", 64), "GET", "/admin/members?cursor=one", strings.Repeat("0", 64), strings.Repeat("B", 42) + "A", 1800000000, 1800000060}
}
func payloadOf(c Challenge) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}
func TestChallengeBinding(t *testing.T) {
	now := time.Unix(1800000001, 0)
	base := fixture()
	if _, _, e := Validate(payloadOf(base), base.KeyID, now); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*Challenge){
		"origin": func(c *Challenge) { c.Origin = "https://evil.example" }, "audience": func(c *Challenge) { c.Audience = "https://other.example" },
		"different-key": func(c *Challenge) { c.KeyID = strings.Repeat("C", 42) + "A" }, "version": func(c *Challenge) { c.V = 2 },
		"expired": func(c *Challenge) { c.ExpiresAt = now.Unix() }, "future": func(c *Challenge) { c.IssuedAt = now.Unix() + 31; c.ExpiresAt = c.IssuedAt + 30 },
		"long-life": func(c *Challenge) { c.ExpiresAt = c.IssuedAt + 121 }, "zero-epoch": func(c *Challenge) { c.DeviceEpoch = 0 },
		"unsafe-epoch": func(c *Challenge) { c.DeviceEpoch = 9007199254740992 }, "empty-uid": func(c *Challenge) { c.UID = "" },
		"bad-hash": func(c *Challenge) { c.BodyHash = strings.Repeat("x", 64) }, "uppercase-hash": func(c *Challenge) { c.TokenHash = strings.Repeat("A", 64) },
		"bad-nonce": func(c *Challenge) { c.Nonce = "short" }, "method": func(c *Challenge) { c.Method = "CONNECT" },
		"absolute-path": func(c *Challenge) { c.Path = "https://evil.example/admin" }, "network-path": func(c *Challenge) { c.Path = "//evil.example/admin" },
		"fragment": func(c *Challenge) { c.Path = "/admin#x" }, "control": func(c *Challenge) { c.Path = "/admin\r\nX:x" },
		"backslash": func(c *Challenge) { c.Path = "/admin\\x" }, "dot-segment": func(c *Challenge) { c.Path = "/admin/../members" }, "encoded-dot": func(c *Challenge) { c.Path = "/admin/%2e%2e/members" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if _, _, e := Validate(payloadOf(c), base.KeyID, now); e == nil {
				t.Fatal("invalid challenge accepted")
			}
		})
	}
}
func TestRejectAmbiguousJSON(t *testing.T) {
	c := fixture()
	b, _ := json.Marshal(c)
	variants := []string{string(b[:len(b)-1]) + `,"v":1}`, string(b[:len(b)-1]) + `,"extra":true}`, string(b) + `{}`, `null`, `[]`, string(b[:len(b)-1]) + `,"path":"/admin/other"}`}
	for _, v := range variants {
		p := base64.RawURLEncoding.EncodeToString([]byte(v))
		if _, _, e := Validate(p, c.KeyID, time.Unix(c.IssuedAt, 0)); e == nil {
			t.Fatalf("ambiguous JSON accepted: %s", v)
		}
	}
}

func TestGoldenWorkerVector(t *testing.T) {
	b, e := os.ReadFile("../../integration/test/vector.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Payload          string                `json:"payload"`
		KeyID            string                `json:"keyId"`
		Now              int64                 `json:"now"`
		SigningDigestHex string                `json:"signingDigestHex"`
		Signature        string                `json:"signature"`
		JWK              struct{ N, E string } `json:"jwk"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	_, digest, e := Validate(v.Payload, v.KeyID, time.Unix(v.Now, 0))
	if e != nil {
		t.Fatal(e)
	}
	if hex.EncodeToString(digest[:]) != v.SigningDigestHex {
		t.Fatal("Worker/Go signing digest mismatch")
	}
	n, _ := base64.RawURLEncoding.DecodeString(v.JWK.N)
	eb, _ := base64.RawURLEncoding.DecodeString(v.JWK.E)
	exp := 0
	for _, b := range eb {
		exp = exp<<8 | int(b)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(v.Signature)
	if e = rsa.VerifyPKCS1v15(&rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}, crypto.SHA256, digest[:], sig); e != nil {
		t.Fatal(e)
	}
}
