package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"eunora.local/pc-auth/internal/localapi"
	"eunora.local/pc-auth/internal/protocol"
	"eunora.local/pc-auth/internal/tpm"
	"eunora.local/pc-auth/internal/ui"
)

const version = "1.0.0"

type registration struct {
	Version          string       `json:"version"`
	Kind             string       `json:"kind"`
	KeyID            string       `json:"keyId"`
	PublicKey        tpm.JWK      `json:"publicKey"`
	LocalChecks      tpm.Metadata `json:"localChecks"`
	Attestation      string       `json:"remoteAttestation"`
	ServerEnrollment string       `json:"serverEnrollment"`
	CreatedAt        string       `json:"exportedAt"`
}

type signer struct {
	key *tpm.Key
	jwk tpm.JWK
}

func (s *signer) KeyID() string                            { return s.jwk.Thumbprint() }
func (s *signer) Identity() (any, error)                   { return newRegistration(s.key, s.jwk), nil }
func (s *signer) SignDigest(digest []byte) ([]byte, error) { return s.key.SignSHA256(digest) }
func newRegistration(k *tpm.Key, j tpm.JWK) registration {
	return registration{version, "eunora-pc-public-registration", j.Thumbprint(), j, k.Metadata(), "not_performed", "not_checked", time.Now().UTC().Format(time.RFC3339)}
}

type manager struct {
	mu        sync.Mutex
	key       *tpm.Key
	jwk       tpm.JWK
	server    *http.Server
	lastSign  time.Time
	lastError string
}

func (m *manager) open(create bool) error {
	if m.key != nil {
		return nil
	}
	key, e := tpm.OpenOrCreate(create)
	if e != nil {
		return e
	}
	j, e := key.PublicJWK()
	if e != nil {
		key.Close()
		return e
	}
	if e = roundTrip(key, j); e != nil {
		key.Close()
		return e
	}
	m.key = key
	m.jwk = j
	return nil
}
func (m *manager) initialize() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.open(true); e != nil {
		return "", fmt.Errorf("TPM 키를 준비하지 못했습니다. TPM과 Windows 사용자 계정을 확인해 주세요.\n%w", e)
	}
	return "TPM 키 확인과 서명 검사가 완료되었습니다.\n등록 파일을 저장해 서버 등록에 사용하세요.", nil
}
func (m *manager) export(path string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.open(false); e != nil {
		return "", errors.New("먼저 ‘PC 키 만들기’를 눌러 주세요")
	}
	data, e := json.MarshalIndent(newRegistration(m.key, m.jwk), "", "  ")
	if e != nil {
		return "", e
	}
	// This file intentionally contains only public material. A TPM private key
	// never enters the program, filesystem or registration document.
	if e = os.WriteFile(path, append(data, '\n'), 0600); e != nil {
		return "", fmt.Errorf("등록 파일을 저장하지 못했습니다: %w", e)
	}
	return "공개 등록 파일을 저장했습니다.\n" + path + "\n\n파일 저장만으로 서버 승인이 되지는 않습니다.", nil
}
func (m *manager) start() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.server != nil {
		return "PC 인증이 이미 실행 중입니다.", nil
	}
	if e := m.open(false); e != nil {
		return "", errors.New("먼저 ‘PC 키 만들기’를 눌러 주세요")
	}
	listener, e := net.Listen("tcp4", protocol.Address)
	if e != nil {
		return "", fmt.Errorf("인증 연결을 열 수 없습니다. 이미 프로그램을 실행했는지 확인해 주세요.\n%w", e)
	}
	handler := localapi.New(&signer{m.key, m.jwk}, func() { m.mu.Lock(); m.lastSign = time.Now(); m.mu.Unlock() })
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	m.server = server
	m.lastError = ""
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.mu.Lock()
			if m.server == server {
				m.server = nil
				m.lastError = "인증 연결이 종료되었습니다"
			}
			m.mu.Unlock()
		}
	}()
	return "PC 인증을 시작했습니다. 이 창을 켜 둔 상태에서 관리자 홈페이지를 사용하세요.\n홈페이지·Worker 연결은 별도 적용이 필요합니다.", nil
}
func (m *manager) stop() (string, error) {
	m.mu.Lock()
	server := m.server
	m.server = nil
	m.mu.Unlock()
	if server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if e := server.Shutdown(ctx); e != nil {
			_ = server.Close()
		}
	}
	return "PC 인증을 중지했습니다.", nil
}
func (m *manager) status() string {
	if !m.mu.TryLock() {
		return "TPM 작업을 처리하고 있습니다. 잠시 기다려 주세요."
	}
	defer m.mu.Unlock()
	key := "TPM 키: 준비 전"
	if m.key != nil {
		key = "TPM 키: 확인됨  |  PC ID: " + m.jwk.Thumbprint()[:16]
	}
	state := "인증: 중지"
	if m.server != nil {
		state = "인증: 실행 중"
	}
	if !m.lastSign.IsZero() {
		state += "  |  마지막 서명: " + m.lastSign.Local().Format("15:04:05")
	}
	if m.lastError != "" {
		state += "  |  " + m.lastError
	}
	return key + "\n" + state + "\n서버 등록 상태는 홈페이지·Worker에서 확인합니다."
}
func (m *manager) close() {
	_, _ = m.stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key != nil {
		_ = m.key.Close()
		m.key = nil
	}
}

func roundTrip(k *tpm.Key, j tpm.JWK) error {
	n, e := base64.RawURLEncoding.DecodeString(j.N)
	if e != nil {
		return e
	}
	eb, e := base64.RawURLEncoding.DecodeString(j.E)
	if e != nil {
		return e
	}
	exponent := 0
	for _, b := range eb {
		exponent = (exponent << 8) | int(b)
	}
	random := make([]byte, 32)
	if _, e = rand.Read(random); e != nil {
		return e
	}
	hash := sha256.Sum256(random)
	signature, e := k.SignSHA256(hash[:])
	if e != nil {
		return e
	}
	if e = rsa.VerifyPKCS1v15(&rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}, crypto.SHA256, hash[:], signature); e != nil {
		return fmt.Errorf("TPM 서명 자체 검사 실패: %w", e)
	}
	return nil
}

func main() {
	m := &manager{}
	defer m.close()
	// Open an existing key only. Ordinary startup never creates a key silently.
	m.mu.Lock()
	_ = m.open(false)
	m.mu.Unlock()
	if e := ui.Run(ui.Actions{Initialize: m.initialize, Export: m.export, Start: m.start, Stop: m.stop, OpenWebsite: openWebsite, Status: m.status}); e != nil {
		fatalMessage(e.Error())
	}
}
