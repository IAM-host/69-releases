// Package localapi exposes a small, origin-restricted loopback signing API.
// This API is not a replacement for server authorization or nonce verification.
package localapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"eunora.local/pc-auth/internal/protocol"
)

type Signer interface {
	KeyID() string
	Identity() (any, error)
	SignDigest([]byte) ([]byte, error)
}

type Handler struct {
	signer Signer
	mu     sync.Mutex
	seen   map[string]int64
	window int64
	count  int
	now    func() time.Time
	onSign func()
}

func New(signer Signer, onSign func()) *Handler {
	return &Handler{signer: signer, seen: map[string]int64{}, now: time.Now, onSign: onSign}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Vary", "Origin")
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(ip).IsLoopback() || r.Host != protocol.Address || r.Header.Get("Origin") != protocol.AdminOrigin {
		respond(w, http.StatusForbidden, map[string]string{"error": "요청 출처가 허용되지 않았습니다"})
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", protocol.AdminOrigin)
	if r.Method == http.MethodOptions {
		if r.Header.Get("Access-Control-Request-Method") != "POST" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for _, v := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
			v = strings.TrimSpace(strings.ToLower(v))
			if v != "" && v != "content-type" && v != "x-eunora-local-request" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		if v := r.Header.Get("Access-Control-Request-Private-Network"); v != "" && v != "true" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Eunora-Local-Request")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != "POST" || r.Header.Get("X-Eunora-Local-Request") != "1" {
		respond(w, 405, map[string]string{"error": "허용되지 않은 요청"})
		return
	}
	content, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || content != "application/json" {
		respond(w, 415, map[string]string{"error": "JSON 요청이 필요합니다"})
		return
	}
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "쿼리는 허용되지 않습니다"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	switch r.URL.Path {
	case "/v1/status":
		if decode(r.Body, new(struct{})) != nil {
			respond(w, 400, map[string]string{"error": "빈 JSON 객체가 필요합니다"})
			return
		}
		respond(w, 200, map[string]any{"version": "1.0.0", "keyId": h.signer.KeyID(), "running": true, "serverEnrollment": "not_checked"})
	case "/v1/identity":
		if decode(r.Body, new(struct{})) != nil {
			respond(w, 400, map[string]string{"error": "빈 JSON 객체가 필요합니다"})
			return
		}
		id, e := h.signer.Identity()
		if e != nil {
			respond(w, 503, map[string]string{"error": "PC 키를 읽을 수 없습니다"})
			return
		}
		respond(w, 200, id)
	case "/v1/sign":
		var req struct {
			Payload string `json:"payload"`
		}
		if decode(r.Body, &req) != nil {
			respond(w, 400, map[string]string{"error": "인증 요청을 읽을 수 없습니다"})
			return
		}
		h.sign(w, req.Payload)
	default:
		respond(w, 404, map[string]string{"error": "지원하지 않는 경로입니다"})
	}
}

func (h *Handler) sign(w http.ResponseWriter, payload string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	challenge, digest, e := protocol.Validate(payload, h.signer.KeyID(), now)
	if e != nil {
		respond(w, 400, map[string]string{"error": e.Error()})
		return
	}
	for k, exp := range h.seen {
		if exp <= now.Unix() {
			delete(h.seen, k)
		}
	}
	if _, ok := h.seen[challenge.Nonce]; ok {
		respond(w, 409, map[string]string{"error": "이미 서명한 요청입니다. 새 요청을 받아 주세요"})
		return
	}
	minute := now.Unix() / 60
	if h.window != minute {
		h.window = minute
		h.count = 0
	}
	if h.count >= 120 || len(h.seen) >= 256 {
		respond(w, 429, map[string]string{"error": "인증 요청이 너무 많습니다"})
		return
	}
	h.count++
	signature, e := h.signer.SignDigest(digest[:])
	if e != nil {
		respond(w, 503, map[string]string{"error": "TPM 서명에 실패했습니다. PC 키 상태를 확인해 주세요"})
		return
	}
	h.seen[challenge.Nonce] = challenge.ExpiresAt
	respond(w, 200, map[string]string{"payload": payload, "signature": base64.RawURLEncoding.EncodeToString(signature), "keyId": h.signer.KeyID(), "algorithm": "RS256"})
	if h.onSign != nil {
		h.onSign()
	}
}

func decode(reader io.Reader, out any) error {
	d := json.NewDecoder(reader)
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("extra JSON data")
	}
	return nil
}
func respond(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
