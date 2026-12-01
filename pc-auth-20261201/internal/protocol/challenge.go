// Package protocol validates the exact request-bound challenges accepted by the local signer.
package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const AdminOrigin = "https://eunora-host.web.app"
const Audience = "https://eunora-worker.eunora.workers.dev"
const Prefix = "EUNORA-PC-AUTH-V1\n"
const Address = "127.0.0.1:32145"

type Challenge struct {
	V           int    `json:"v"`
	Audience    string `json:"aud"`
	Origin      string `json:"origin"`
	UID         string `json:"uid"`
	KeyID       string `json:"keyId"`
	DeviceEpoch int64  `json:"deviceEpoch"`
	TokenHash   string `json:"tokenHash"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	BodyHash    string `json:"bodyHash"`
	Nonce       string `json:"nonce"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

// Validate performs local defense in depth. The Worker must independently
// verify the signature, active registration, Firebase token and single-use nonce.
func Validate(payload, keyID string, now time.Time) (Challenge, [32]byte, error) {
	var c Challenge
	var zero [32]byte
	if len(payload) == 0 || len(payload) > 8192 {
		return c, zero, errors.New("challenge 크기가 올바르지 않습니다")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || !utf8.Valid(decoded) || base64.RawURLEncoding.EncodeToString(decoded) != payload {
		return c, zero, errors.New("challenge 인코딩이 올바르지 않습니다")
	}
	// Duplicate JSON members create differing interpretations across runtimes.
	if err = uniqueFields(decoded); err != nil {
		return c, zero, err
	}
	d := json.NewDecoder(bytes.NewReader(decoded))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, zero, errors.New("challenge 형식이 올바르지 않습니다")
	}
	if d.Decode(new(any)) != io.EOF {
		return c, zero, errors.New("challenge 뒤에 데이터가 있습니다")
	}
	if c.V != 1 || c.Audience != Audience || c.Origin != AdminOrigin || c.KeyID != keyID {
		return c, zero, errors.New("이 홈페이지·PC의 인증 요청이 아닙니다")
	}
	if len(c.UID) == 0 || len(c.UID) > 128 || strings.IndexFunc(c.UID, unicode.IsControl) >= 0 || c.DeviceEpoch < 1 || c.DeviceEpoch > 9007199254740991 {
		return c, zero, errors.New("관리자·기기 정보가 올바르지 않습니다")
	}
	if !isB64(c.KeyID, 32) || !isB64(c.Nonce, 32) || !isHash(c.TokenHash) || !isHash(c.BodyHash) {
		return c, zero, errors.New("인증 요청 해시가 올바르지 않습니다")
	}
	switch c.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return c, zero, errors.New("지원하지 않는 요청 방식입니다")
	}
	if !validPath(c.Path) {
		return c, zero, errors.New("인증 요청 경로가 올바르지 않습니다")
	}
	seconds := now.Unix()
	if c.IssuedAt <= 0 || c.IssuedAt > seconds+30 || c.ExpiresAt <= seconds || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > 120 || c.IssuedAt < seconds-120 {
		return c, zero, errors.New("인증 요청이 만료되었습니다. PC 시간을 확인해 주세요")
	}
	return c, sha256.Sum256([]byte(Prefix + payload)), nil
}

func isB64(s string, n int) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}
func isHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func validPath(s string) bool {
	if len(s) == 0 || len(s) > 2048 || s[0] != '/' || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "#\\") || strings.IndexFunc(s, func(r rune) bool { return r > 127 || unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	u, e := url.ParseRequestURI(s)
	if e != nil || u.IsAbs() || u.Host != "" {
		return false
	}
	// URL parsers normalize dot segments; accepting both spellings is ambiguous.
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func uniqueFields(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return errors.New("challenge 객체가 필요합니다")
	}
	seen := map[string]bool{}
	for d.More() {
		t, e := d.Token()
		if e != nil {
			return e
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return errors.New("challenge 중복 필드")
		}
		seen[k] = true
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil {
			return e
		}
	}
	if _, e = d.Token(); e != nil {
		return e
	}
	if len(seen) != 13 {
		return fmt.Errorf("challenge 필드 수가 올바르지 않습니다: %d", len(seen))
	}
	return nil
}
