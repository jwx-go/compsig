# compsig

Post-quantum composite signatures for [github.com/lestrrat-go/jwx](https://github.com/lestrrat-go/jwx), tracking [draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/). This version implements **draft-ietf-jose-pq-composite-sigs-07** (November 2026), which defers the construction to [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073). Each composite algorithm pairs ML-DSA (FIPS 204) with a traditional signature scheme; both component signatures must verify for the composite to be accepted.

## Status

**Experimental.** This module tracks an active IETF draft. The underlying cryptographic construction is inherited from the more mature [draft-ietf-lamps-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/), but the JOSE-specific bindings (algorithm identifiers, JWK shape) may shift as the draft evolves. Do not rely on on-wire compatibility across releases until the draft reaches WG Last Call.

## Installation

```
go get github.com/jwx-go/compsig/v4
```

## Usage

Side-effect import registers all seven composite algorithms with jwx. It transitively pulls in `github.com/jwx-go/mldsa` and `github.com/jwx-go/ed448`, so pure `ML-DSA-44/65/87` and `Ed448` are also registered.

```go
import _ "github.com/jwx-go/compsig/v4"
```

### Sign and verify

```go
import (
    compsig "github.com/jwx-go/compsig/v4"
    "github.com/lestrrat-go/jwx/v4/jws"
)

sk, _ := compsig.GenerateKey(compsig.MLDSA65ES256())
pub := sk.Public()

signed, _ := jws.Sign(payload, jws.WithKey(compsig.MLDSA65ES256(), sk))
verified, _ := jws.Verify(signed, jws.WithKey(compsig.MLDSA65ES256(), pub))
```

### JWK round-trip

```go
import (
    compsig "github.com/jwx-go/compsig/v4"
    "github.com/lestrrat-go/jwx/v4/jwk"
)

sk, _ := compsig.GenerateKey(compsig.MLDSA65Ed25519())
jwkKey, _ := jwk.Import[jwk.Key](sk)

pubJWK, _ := jwkKey.PublicKey()
```

## Algorithms

Each composite algorithm uses the `AKP` (Algorithm Key Pair) JWK key type, discriminated by the `alg` field. Public and private key material is a concatenation of the ML-DSA component followed by the traditional component.

| Algorithm | ML-DSA | Traditional | Pre-hash |
|-----------|--------|-------------|----------|
| ML-DSA-44-ES256 | ML-DSA-44 | ECDSA P-256 | SHA-256 |
| ML-DSA-65-ES256 | ML-DSA-65 | ECDSA P-256 | SHA-512 |
| ML-DSA-65-ES384 | ML-DSA-65 | ECDSA P-384 | SHA-512 |
| ML-DSA-87-ES384 | ML-DSA-87 | ECDSA P-384 | SHA-512 |
| ML-DSA-44-Ed25519 | ML-DSA-44 | Ed25519 | SHA-512 |
| ML-DSA-65-Ed25519 (deprecated) | ML-DSA-65 | Ed25519 | SHA-512 |
| ML-DSA-87-Ed448 (deprecated) | ML-DSA-87 | Ed448 | SHAKE256(64) |

The two deprecated algorithms are not in draft-07. They stay registered so existing code keeps working, but they may be removed in a future major version.

Note: the ECDSA component inside the composite is encoded as ASN.1 DER-encoded `Ecdsa-Sig-Value` (inherited from LAMPS), not the JOSE fixed-length `r‖s` encoding.

## Wire-format change: raw message representative

Releases up to and including v4.0.6 signed `base64url(M')`, where `M' = Prefix || Label || 0x00 || PH(M)`. draft-07 and RFC 10073 sign the raw `M'` bytes, and the draft-07 Appendix A.1 vectors verify only that way. This version signs and verifies the raw `M'`, so:

- Signatures made by v4.0.6 and earlier no longer verify by default, and signatures made by this version do not verify under v4.0.6 and earlier. The `alg` name is unchanged, so the failure shows only as an invalid signature.
- Signing always produces the raw form. There is no option to sign the old form.
- Public keys and JWK `pub` values are unchanged.

### Accepting old signatures (opt-in)

To keep verifying tokens that were issued by v4.0.6 or earlier, enable legacy verification. Verification then tries the raw form first and falls back to `base64url(M')`; both components must verify under the same form. It is off by default.

```go
// For one key (raw *compsig.PublicKey passed to jws.Verify):
verified, err := jws.Verify(signed, jws.WithKey(alg, pub.AllowLegacyBase64URL()))

// For the whole process (needed when verifying with a jwk.Key):
compsig.SetLegacyBase64URLVerification(true)
```

Turn it off once old tokens have expired.

### Private key encoding

draft-07 §4.2.2 stores the ECDSA private key as a DER `ECPrivateKey` (51 bytes for P-256, 64 for P-384), not the raw scalar. `compsig.NewPrivateKey` accepts both forms; the length tells them apart. JWKs created from a `*compsig.PrivateKey` now carry the draft form in `priv`; JWKs with the old raw form still load.

`PrivateKey.MarshalBinary` is unchanged and still returns `mldsaSeed || raw scalar`, so code that stores that output (for example inside PKCS#8 PEM) keeps producing and reading the same bytes. Use `PrivateKey.MarshalDraftBinary` for the draft-07 form. Ed25519 and Ed448 keys are the same in both.

## License

MIT
