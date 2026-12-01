package tpm

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"testing"
)

func TestPublicBlobRoundTrip(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 24+3+256)
	for index, value := range []uint32{0x31415352, 2048, 3, 256, 0, 0} {
		binary.LittleEndian.PutUint32(blob[index*4:], value)
	}
	copy(blob[24:], []byte{1, 0, 1})
	copy(blob[27:], private.N.Bytes())
	public, err := parsePublicBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := base64.RawURLEncoding.DecodeString(public.N)
	if new(big.Int).SetBytes(n).Cmp(private.N) != 0 || public.E != "AQAB" {
		t.Fatal("public parameters changed")
	}
	canonical := `{"e":"AQAB","kty":"RSA","n":"` + public.N + `"}`
	digest := sha256.Sum256([]byte(canonical))
	if public.Thumbprint() != base64.RawURLEncoding.EncodeToString(digest[:]) {
		t.Fatal("wrong RFC 7638 thumbprint")
	}
	encoded, _ := json.Marshal(public)
	var values map[string]any
	_ = json.Unmarshal(encoded, &values)
	if len(values) != 5 {
		t.Fatal("unexpected public JWK fields")
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := values[name]; ok {
			t.Fatalf("private parameter %s exported", name)
		}
	}
	for _, mutation := range []func([]byte){
		func(b []byte) { b[0] = 0 },
		func(b []byte) { binary.LittleEndian.PutUint32(b[4:], 4096) },
		func(b []byte) { binary.LittleEndian.PutUint32(b[8:], ^uint32(0)) },
		func(b []byte) { binary.LittleEndian.PutUint32(b[12:], 255) },
		func(b []byte) { b[16] = 1 },
		func(b []byte) { b[26] = 3 },
		func(b []byte) { b[27] = 0 },
	} {
		changed := append([]byte(nil), blob...)
		mutation(changed)
		if _, err := parsePublicBlob(changed); err == nil {
			t.Fatal("malformed public key accepted")
		}
	}
	for _, size := range []int{0, 1, 23, 24, len(blob) - 1} {
		if _, err := parsePublicBlob(blob[:size]); err == nil {
			t.Fatalf("truncated length %d accepted", size)
		}
	}
	if _, err := parsePublicBlob(append(blob, 0)); err == nil {
		t.Fatal("trailing data accepted")
	}
}
