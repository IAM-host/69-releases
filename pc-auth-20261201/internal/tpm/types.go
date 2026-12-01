// Package tpm owns the Windows per-user TPM signing key. It never exports a
// private key and never substitutes a software key when the TPM is unavailable.
package tpm

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const (
	ProviderName = "Microsoft Platform Crypto Provider"
	KeyName      = "EUNORA.AdminPcAuth.v1"
	KeyBits      = 2048
)

var ErrUnsupported = errors.New("TPM authentication requires Windows with Microsoft Platform Crypto Provider")

// JWK is the public RSA key only. The modulus and exponent are unsigned
// big-endian integers encoded with unpadded base64url, as required by RFC 7518.
type JWK struct {
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// Thumbprint returns the RFC 7638 SHA-256 identifier. Only the three required
// RSA public members participate, in lexicographic order.
func (j JWK) Thumbprint() string {
	canonical, _ := json.Marshal(struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}{j.E, j.Kty, j.N})
	digest := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// Metadata describes local CNG checks. It is not remote TPM attestation: a
// server must approve enrollment through a trusted channel rather than trusting
// an arbitrary client's assertion that its key lives in a TPM.
type Metadata struct {
	Provider       string `json:"provider"`
	KeyName        string `json:"key_name"`
	Algorithm      string `json:"algorithm"`
	Bits           int    `json:"bits"`
	HardwareBacked bool   `json:"hardware_backed"`
	ExportPolicy   uint32 `json:"export_policy"`
}
