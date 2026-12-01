package tpm

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
)

func parsePublicBlob(blob []byte) (JWK, error) {
	if len(blob) < 24 {
		return JWK{}, errors.New("truncated RSA public key header")
	}
	magic := binary.LittleEndian.Uint32(blob[0:4])
	bits := binary.LittleEndian.Uint32(blob[4:8])
	exponentSize := binary.LittleEndian.Uint32(blob[8:12])
	modulusSize := binary.LittleEndian.Uint32(blob[12:16])
	p1 := binary.LittleEndian.Uint32(blob[16:20])
	p2 := binary.LittleEndian.Uint32(blob[20:24])
	if magic != 0x31415352 || bits != KeyBits || exponentSize == 0 || exponentSize > 8 || modulusSize != KeyBits/8 || p1 != 0 || p2 != 0 || uint64(len(blob)) != 24+uint64(exponentSize)+uint64(modulusSize) {
		return JWK{}, errors.New("invalid RSA-2048 public key blob")
	}
	exponent := blob[24 : 24+int(exponentSize)]
	modulus := blob[24+int(exponentSize):]
	if len(exponent) != 3 || exponent[0] != 1 || exponent[1] != 0 || exponent[2] != 1 || modulus[0]&0x80 == 0 {
		return JWK{}, errors.New("unsupported RSA public key parameters")
	}
	return JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(modulus), E: base64.RawURLEncoding.EncodeToString(exponent), Alg: "RS256", Use: "sig"}, nil
}
