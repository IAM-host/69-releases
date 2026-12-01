//go:build windows

package tpm

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const (
	nteBadKeyset = uint32(0x80090016)
	nteNotFound  = uint32(0x80090011)
	nteExists    = uint32(0x8009000f)
	hardwareFlag = uint32(1)
	allowSigning = uint32(2)
	padPKCS1Flag = uintptr(2)
)

var (
	cngOnce                                                    sync.Once
	cngError                                                   error
	openProvider, openKey, createKey, setProperty, getProperty *syscall.Proc
	finalizeKey, exportKey, signHash, deleteKey, freeObject    *syscall.Proc
)

func loadCNG() error {
	cngOnce.Do(func() {
		// kernel32 is a Windows KnownDLL. Ask the OS for its real System32 path;
		// do not trust a PATH, SystemRoot, working-directory, or adjacent DLL.
		kernel := syscall.NewLazyDLL("kernel32.dll")
		getSystemDirectory := kernel.NewProc("GetSystemDirectoryW")
		var buffer [32768]uint16
		length, _, failure := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
		if length == 0 || length >= uintptr(len(buffer)) {
			cngError = fmt.Errorf("locate Windows System32: %v", failure)
			return
		}
		library, err := syscall.LoadDLL(syscall.UTF16ToString(buffer[:length]) + "\\ncrypt.dll")
		if err != nil {
			cngError = fmt.Errorf("load Windows CNG: %w", err)
			return
		}
		functions := []struct {
			name        string
			destination **syscall.Proc
		}{
			{"NCryptOpenStorageProvider", &openProvider}, {"NCryptOpenKey", &openKey},
			{"NCryptCreatePersistedKey", &createKey}, {"NCryptSetProperty", &setProperty},
			{"NCryptGetProperty", &getProperty}, {"NCryptFinalizeKey", &finalizeKey},
			{"NCryptExportKey", &exportKey}, {"NCryptSignHash", &signHash},
			{"NCryptDeleteKey", &deleteKey}, {"NCryptFreeObject", &freeObject},
		}
		for _, function := range functions {
			*function.destination, err = library.FindProc(function.name)
			if err != nil {
				cngError = fmt.Errorf("resolve Windows CNG: %w", err)
				return
			}
		}
		// The system DLL stays loaded for the process lifetime. Procedures above
		// must remain valid while any Key still owns a native handle.
	})
	return cngError
}

// Key owns native CNG handles. The mutex serializes signing and closing; callers
// must retain the pointer rather than copying the value.
type Key struct {
	mu       sync.Mutex
	provider uintptr
	key      uintptr
	metadata Metadata
	public   JWK
}

func wide(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func statusErr(operation string, status uintptr) error {
	return fmt.Errorf("%s failed (CNG 0x%08X)", operation, uint32(status))
}

func getUint(handle uintptr, property string) (uint32, error) {
	var value, size uint32
	name := wide(property)
	status, _, _ := getProperty.Call(handle, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&value)), 4, uintptr(unsafe.Pointer(&size)), 0)
	runtime.KeepAlive(name)
	if uint32(status) != 0 {
		return 0, statusErr("read "+property, status)
	}
	if size != 4 {
		return 0, fmt.Errorf("unexpected CNG property length for %s", property)
	}
	return value, nil
}

func setUint(handle uintptr, property string, value uint32) error {
	name := wide(property)
	status, _, _ := setProperty.Call(handle, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&value)), 4, 0)
	runtime.KeepAlive(name)
	if uint32(status) != 0 {
		return statusErr("set "+property, status)
	}
	return nil
}

// OpenOrCreate opens the current user's persisted key. Creation is explicit:
// false never creates a key; true creates only when the key does not exist.
// There is no overwrite flag, machine-wide key, private export, or fallback KSP.
func OpenOrCreate(create bool) (_ *Key, err error) {
	if err := loadCNG(); err != nil {
		return nil, err
	}
	key := &Key{}
	defer func() {
		if err != nil {
			_ = key.Close()
		}
	}()
	providerName := wide(ProviderName)
	status, _, _ := openProvider.Call(uintptr(unsafe.Pointer(&key.provider)), uintptr(unsafe.Pointer(providerName)), 0)
	runtime.KeepAlive(providerName)
	if uint32(status) != 0 {
		return nil, statusErr("open TPM provider", status)
	}
	impl, err := getUint(key.provider, "Impl Type")
	if err != nil {
		return nil, err
	}
	if impl&hardwareFlag == 0 {
		return nil, errors.New("the selected CNG provider is not hardware-backed")
	}
	name := wide(KeyName)
	status, _, _ = openKey.Call(key.provider, uintptr(unsafe.Pointer(&key.key)), uintptr(unsafe.Pointer(name)), 0, 0)
	runtime.KeepAlive(name)
	if uint32(status) != 0 {
		if !create || (uint32(status) != nteBadKeyset && uint32(status) != nteNotFound) {
			return nil, statusErr("open TPM signing key", status)
		}
		algorithm := wide("RSA")
		status, _, _ = createKey.Call(key.provider, uintptr(unsafe.Pointer(&key.key)), uintptr(unsafe.Pointer(algorithm)), uintptr(unsafe.Pointer(name)), 0, 0)
		runtime.KeepAlive(algorithm)
		runtime.KeepAlive(name)
		if uint32(status) == nteExists {
			status, _, _ = openKey.Call(key.provider, uintptr(unsafe.Pointer(&key.key)), uintptr(unsafe.Pointer(name)), 0, 0)
			runtime.KeepAlive(name)
			if uint32(status) != 0 {
				return nil, statusErr("open concurrently created TPM key", status)
			}
		} else {
			if uint32(status) != 0 {
				return nil, statusErr("create TPM signing key", status)
			}
			unfinalized := true
			defer func() {
				// Only a just-created, unfinished key may be removed on failure.
				// Never remove an existing or finalized authentication identity.
				if err != nil && unfinalized && key.key != 0 {
					s, _, _ := deleteKey.Call(key.key, 0)
					if uint32(s) == 0 {
						key.key = 0
					}
				}
			}()
			if err = setUint(key.key, "Length", KeyBits); err != nil {
				return nil, err
			}
			if err = setUint(key.key, "Key Usage", allowSigning); err != nil {
				return nil, err
			}
			if err = setUint(key.key, "Export Policy", 0); err != nil {
				return nil, err
			}
			status, _, _ = finalizeKey.Call(key.key, 0)
			if uint32(status) != 0 {
				return nil, statusErr("finalize TPM signing key", status)
			}
			unfinalized = false
		}
	}
	bits, err := getUint(key.key, "Length")
	if err != nil {
		return nil, err
	}
	usage, err := getUint(key.key, "Key Usage")
	if err != nil {
		return nil, err
	}
	export, err := getUint(key.key, "Export Policy")
	if err != nil {
		return nil, err
	}
	if bits != KeyBits || usage != allowSigning || export != 0 {
		return nil, errors.New("existing TPM key does not match the required RSA-2048 signing-only non-exportable policy")
	}
	key.public, err = readPublicKey(key.key)
	if err != nil {
		return nil, err
	}
	key.metadata = Metadata{Provider: ProviderName, KeyName: KeyName, Algorithm: "RS256", Bits: KeyBits, HardwareBacked: true, ExportPolicy: export}
	return key, nil
}

func readPublicKey(handle uintptr) (JWK, error) {
	blobName := wide("RSAPUBLICBLOB")
	var size uint32
	status, _, _ := exportKey.Call(handle, 0, uintptr(unsafe.Pointer(blobName)), 0, 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	runtime.KeepAlive(blobName)
	if uint32(status) != 0 {
		return JWK{}, statusErr("size TPM public key", status)
	}
	if size < 24 || size > 4096 {
		return JWK{}, errors.New("unexpected public key blob size")
	}
	blob := make([]byte, size)
	status, _, _ = exportKey.Call(handle, 0, uintptr(unsafe.Pointer(blobName)), 0, uintptr(unsafe.Pointer(&blob[0])), uintptr(size), uintptr(unsafe.Pointer(&size)), 0)
	runtime.KeepAlive(blobName)
	runtime.KeepAlive(blob)
	if uint32(status) != 0 {
		return JWK{}, statusErr("read TPM public key", status)
	}
	if size > uint32(len(blob)) {
		return JWK{}, errors.New("invalid CNG public key output length")
	}
	return parsePublicBlob(blob[:size])
}

func (k *Key) PublicJWK() (JWK, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key == 0 {
		return JWK{}, errors.New("TPM signing key is closed")
	}
	return k.public, nil
}

func (k *Key) Metadata() Metadata { k.mu.Lock(); defer k.mu.Unlock(); return k.metadata }

func (k *Key) SignSHA256(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("TPM signing requires a 32-byte SHA-256 digest")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key == 0 {
		return nil, errors.New("TPM signing key is closed")
	}
	algorithm := wide("SHA256")
	padding := struct{ Algorithm *uint16 }{algorithm}
	signature := make([]byte, KeyBits/8)
	var written uint32
	status, _, _ := signHash.Call(k.key, uintptr(unsafe.Pointer(&padding)), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)), uintptr(unsafe.Pointer(&signature[0])), uintptr(len(signature)), uintptr(unsafe.Pointer(&written)), padPKCS1Flag)
	runtime.KeepAlive(digest)
	runtime.KeepAlive(algorithm)
	runtime.KeepAlive(padding)
	runtime.KeepAlive(signature)
	if uint32(status) != 0 {
		return nil, statusErr("TPM signature", status)
	}
	if written != KeyBits/8 {
		return nil, errors.New("unexpected TPM signature length")
	}
	return signature[:written], nil
}

func (k *Key) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var first error
	for _, handle := range []*uintptr{&k.key, &k.provider} {
		if *handle == 0 {
			continue
		}
		status, _, _ := freeObject.Call(*handle)
		if uint32(status) != 0 && first == nil {
			first = statusErr("close CNG object", status)
		}
		*handle = 0
	}
	return first
}
