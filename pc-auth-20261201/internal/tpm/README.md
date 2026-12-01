# TPM key boundary

The Windows implementation opens `Microsoft Platform Crypto Provider` by its
exact provider name and requires its `Impl Type` hardware flag. It creates a
**per-user** persisted key named `EUNORA.AdminPcAuth.v1` only after an explicit
`OpenOrCreate(true)` call. Normal startup can use `OpenOrCreate(false)`.

The key is RSA-2048, signing-only, with `Export Policy = 0`. The same policy is
checked when reopening an existing key. Existing identities are never overwritten
or deleted by this component. Only a newly created, not-yet-finalized key is
eligible for failure cleanup. Public RSA blobs/JWKs can be exported; private
parameters have no export API. An unavailable or incompatible TPM fails closed,
with no software provider fallback.

`SignSHA256` signs exactly one 32-byte digest using RSASSA-PKCS1-v1_5 with SHA-256
(JWK algorithm `RS256`). CNG objects are serialized and freed by `Close`.
`ncrypt.dll` is loaded using the absolute OS-reported System32 path.

These local checks **are not remote TPM attestation**. An arbitrary enrollment
client can lie about its provider metadata. Server approval must use a trusted,
supervised channel; approval must not be granted merely because the submitted
JSON says `hardware_backed: true`. This component also does not isolate the key
from malware already executing as the same Windows user. TPM reset, motherboard
replacement, reinstall, or a different Windows account may require a new
enrollment and revocation of the previous device key.

Pure public-blob parsing and RFC 7638 thumbprints are tested on Linux. Windows
amd64 compilation/vet validates the Go/Win32 ABI declarations at build time;
actual CNG key creation, signing and reopening must be checked on a Windows TPM.
