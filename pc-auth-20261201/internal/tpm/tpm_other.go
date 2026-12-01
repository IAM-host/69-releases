//go:build !windows

package tpm

type Key struct{}

func OpenOrCreate(create bool) (*Key, error)   { return nil, ErrUnsupported }
func (*Key) PublicJWK() (JWK, error)           { return JWK{}, ErrUnsupported }
func (*Key) SignSHA256([]byte) ([]byte, error) { return nil, ErrUnsupported }
func (*Key) Metadata() Metadata                { return Metadata{} }
func (*Key) Close() error                      { return nil }
