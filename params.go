package compsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"filippo.io/mldsa"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/lestrrat-go/dsig"
	"github.com/lestrrat-go/jwx/v4/jwa"
)

// Prefix is the fixed 32-byte ASCII domain separator defined in RFC 10073
// §3.2 and used by draft-ietf-jose-pq-composite-sigs-07 §4.
const Prefix = "CompositeAlgorithmSignatures2025"

// MLDSA44ES256 returns the ML-DSA-44 + ECDSA P-256 composite signature algorithm identifier.
func MLDSA44ES256() jwa.SignatureAlgorithm { return algMLDSA44ES256 }

// MLDSA65ES256 returns the ML-DSA-65 + ECDSA P-256 composite signature algorithm identifier.
func MLDSA65ES256() jwa.SignatureAlgorithm { return algMLDSA65ES256 }

// MLDSA65ES384 returns the ML-DSA-65 + ECDSA P-384 composite signature algorithm identifier.
func MLDSA65ES384() jwa.SignatureAlgorithm { return algMLDSA65ES384 }

// MLDSA87ES384 returns the ML-DSA-87 + ECDSA P-384 composite signature algorithm identifier.
func MLDSA87ES384() jwa.SignatureAlgorithm { return algMLDSA87ES384 }

// MLDSA44Ed25519 returns the ML-DSA-44 + Ed25519 composite signature algorithm identifier.
func MLDSA44Ed25519() jwa.SignatureAlgorithm { return algMLDSA44Ed25519 }

// MLDSA65Ed25519 returns the ML-DSA-65 + Ed25519 composite signature algorithm identifier.
//
// Deprecated: draft-ietf-jose-pq-composite-sigs-07 does not list
// ML-DSA-65-Ed25519. It stays registered so that existing callers keep
// working, but it is not part of the draft and may be removed in a future
// major version.
func MLDSA65Ed25519() jwa.SignatureAlgorithm { return algMLDSA65Ed25519 }

// MLDSA87Ed448 returns the ML-DSA-87 + Ed448 composite signature algorithm identifier.
//
// Deprecated: draft-ietf-jose-pq-composite-sigs-07 does not list
// ML-DSA-87-Ed448. It stays registered so that existing callers keep
// working, but it is not part of the draft and may be removed in a future
// major version.
func MLDSA87Ed448() jwa.SignatureAlgorithm { return algMLDSA87Ed448 }

var (
	algMLDSA44ES256   = jwa.NewSignatureAlgorithm("ML-DSA-44-ES256")
	algMLDSA65ES256   = jwa.NewSignatureAlgorithm("ML-DSA-65-ES256")
	algMLDSA65ES384   = jwa.NewSignatureAlgorithm("ML-DSA-65-ES384")
	algMLDSA87ES384   = jwa.NewSignatureAlgorithm("ML-DSA-87-ES384")
	algMLDSA44Ed25519 = jwa.NewSignatureAlgorithm("ML-DSA-44-Ed25519")
	algMLDSA65Ed25519 = jwa.NewSignatureAlgorithm("ML-DSA-65-Ed25519")
	algMLDSA87Ed448   = jwa.NewSignatureAlgorithm("ML-DSA-87-Ed448")
)

// mldsaName65 is the pure ML-DSA-65 algorithm name registered by jwx-go/mldsa.
const mldsaName65 = "ML-DSA-65"

// traditionalOps encapsulates the per-algorithm operations for the "T" half
// of a composite ML-DSA + T signature.
//
// The sign hook receives the caller-supplied entropy source from
// compSigDsig.Sign. Randomized traditional algorithms must consume r,
// defaulting to rand.Reader only when r == nil. Deterministic algorithms may
// ignore r.
type traditionalOps struct {
	pubSize  int // marshaled public key size
	privSize int // marshaled private key size (the form MarshalBinary emits)

	// privDERSize, parsePrivDER and marshalPrivDER describe the draft-07
	// serialization of the traditional private key, which differs from the
	// raw form for ECDSA (an ECPrivateKey, draft-07 §4.2.2). Variants whose
	// draft form equals the raw form (Ed25519, Ed448) leave them zero/nil.
	// newPrivateKeyForInfo accepts both lengths; the JWK "priv" field is
	// written in the draft form.
	privDERSize    int
	parsePrivDER   func(raw []byte) (any, error)
	marshalPrivDER func(key any) ([]byte, error)

	// sigSize / sigMaxSize gate the trailing component length in
	// compSigDsig.Verify before dispatching to the inner verifier.
	//
	// For fixed-length signature schemes (Ed25519, Ed448), sigSize is
	// the exact required length and sigMaxSize equals sigSize: any
	// other length is rejected. For variable-length DER-encoded ECDSA,
	// sigSize is 0 and sigMaxSize is the maximum DER-encoded
	// Ecdsa-Sig-Value length per curve; the verifier accepts (0,
	// sigMaxSize].
	//
	// The composite layer's check is defense-in-depth: every
	// traditional verifier in this table also rejects wrong lengths,
	// but a future variant whose verifier is less strict (or a
	// dsig-backend swap) would otherwise turn an unbounded suffix into
	// a forgery-amplification primitive — `mldsaSig || tradSig ||
	// JUNK` could verify if the inner verifier ignored trailing bytes.
	sigSize    int
	sigMaxSize int

	generate    func(r io.Reader) (priv any, pub any, err error)
	parsePriv   func(raw []byte) (any, error)
	parsePub    func(raw []byte) (any, error)
	marshalPriv func(key any) ([]byte, error)
	marshalPub  func(key any) ([]byte, error)
	publicFrom  func(priv any) (any, error)
	sign        func(priv any, mPrime []byte, r io.Reader) ([]byte, error)
	verify      func(pub any, mPrime, sig []byte) error
}

// algInfo drives registration, signing, and verification for a single
// composite variant. Every composite algorithm is described by exactly one
// entry in compSigAlgs.
type algInfo struct {
	name         string
	alg          jwa.SignatureAlgorithm
	mldsaAlgName string // matches the algorithm name registered by jwx-go/mldsa
	mldsaParams  mldsa.Parameters
	mldsaSigSize int
	mldsaPubSize int
	label        []byte
	prehash      func(msg []byte) []byte
	trad         *traditionalOps
}

// compSigAlgs is the canonical table of all seven composite algorithms.
// Ordered by ML-DSA security level then traditional algorithm for readability.
var compSigAlgs = []*algInfo{
	{
		name:         "ML-DSA-44-ES256",
		alg:          algMLDSA44ES256,
		mldsaAlgName: "ML-DSA-44",
		mldsaParams:  mldsa.MLDSA44(),
		mldsaSigSize: mldsa.MLDSA44().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA44().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
		prehash:      prehashSHA256,
		trad:         ecdsaP256Ops,
	},
	{
		name:         "ML-DSA-65-ES256",
		alg:          algMLDSA65ES256,
		mldsaAlgName: mldsaName65,
		mldsaParams:  mldsa.MLDSA65(),
		mldsaSigSize: mldsa.MLDSA65().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA65().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
		prehash:      prehashSHA512,
		trad:         ecdsaP256Ops,
	},
	{
		name:         "ML-DSA-65-ES384",
		alg:          algMLDSA65ES384,
		mldsaAlgName: mldsaName65,
		mldsaParams:  mldsa.MLDSA65(),
		mldsaSigSize: mldsa.MLDSA65().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA65().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
		prehash:      prehashSHA512,
		trad:         ecdsaP384Ops,
	},
	{
		name:         "ML-DSA-87-ES384",
		alg:          algMLDSA87ES384,
		mldsaAlgName: "ML-DSA-87",
		mldsaParams:  mldsa.MLDSA87(),
		mldsaSigSize: mldsa.MLDSA87().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA87().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
		prehash:      prehashSHA512,
		trad:         ecdsaP384Ops,
	},
	{
		name:         "ML-DSA-44-Ed25519",
		alg:          algMLDSA44Ed25519,
		mldsaAlgName: "ML-DSA-44",
		mldsaParams:  mldsa.MLDSA44(),
		mldsaSigSize: mldsa.MLDSA44().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA44().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA44-Ed25519-SHA512"),
		prehash:      prehashSHA512,
		trad:         ed25519Ops,
	},
	{
		name:         "ML-DSA-65-Ed25519",
		alg:          algMLDSA65Ed25519,
		mldsaAlgName: mldsaName65,
		mldsaParams:  mldsa.MLDSA65(),
		mldsaSigSize: mldsa.MLDSA65().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA65().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA65-Ed25519-SHA512"),
		prehash:      prehashSHA512,
		trad:         ed25519Ops,
	},
	{
		name:         "ML-DSA-87-Ed448",
		alg:          algMLDSA87Ed448,
		mldsaAlgName: "ML-DSA-87",
		mldsaParams:  mldsa.MLDSA87(),
		mldsaSigSize: mldsa.MLDSA87().SignatureSize(),
		mldsaPubSize: mldsa.MLDSA87().PublicKeySize(),
		label:        []byte("COMPSIG-MLDSA87-Ed448-SHAKE256"),
		prehash:      prehashSHAKE256_64,
		trad:         ed448Ops,
	},
}

func lookupAlgInfo(alg jwa.SignatureAlgorithm) (*algInfo, bool) {
	name := alg.String()
	for _, info := range compSigAlgs {
		if info.name == name {
			return info, true
		}
	}
	return nil, false
}

func lookupAlgInfoByName(name string) (*algInfo, bool) {
	for _, info := range compSigAlgs {
		if info.name == name {
			return info, true
		}
	}
	return nil, false
}

// --- Pre-hash functions ---

func prehashSHA256(msg []byte) []byte {
	h := sha256.Sum256(msg)
	return h[:]
}

func prehashSHA512(msg []byte) []byte {
	h := sha512.Sum512(msg)
	return h[:]
}

func prehashSHAKE256_64(msg []byte) []byte {
	return sha3.SumSHAKE256(msg, 64)
}

// --- Traditional operations: ECDSA P-256 / P-384 ---

// ES256 and ES384 use ASN.1 DER-encoded Ecdsa-Sig-Value per the LAMPS
// SerializeSignatureValue routine that the JOSE composite draft inherits.
// This differs from the JWS r||s format, so ECDSA operations dispatch through
// dsig.SignECDSADER / VerifyECDSADER (added in dsig v1.2.2) rather than the
// jwsbb "ES256"/"ES384" path which produces r||s.

var ecdsaP256Ops = &traditionalOps{
	pubSize:     65, // 0x04 || X(32) || Y(32)
	privSize:    32, // scalar d (P-256 field size)
	privDERSize: 51, // ECPrivateKey, draft-07 §4.2.2
	sigSize:     0,  // variable-length DER
	sigMaxSize:  72, // SEQUENCE { INTEGER (≤33 bytes) × 2 } per RFC 5912
	generate:    func(r io.Reader) (any, any, error) { return generateECDSA(elliptic.P256(), r) },
	parsePriv:   func(raw []byte) (any, error) { return parseECDSAPriv(elliptic.P256(), raw) },
	parsePub:    func(raw []byte) (any, error) { return parseECDSAPub(elliptic.P256(), raw) },
	marshalPriv: marshalECDSAPriv,
	marshalPub:  marshalECDSAPub,
	publicFrom:  ecdsaPublicFrom,
	sign:        ecdsaDERSigner(crypto.SHA256),

	parsePrivDER: func(raw []byte) (any, error) {
		return parseECDSAPrivDER(elliptic.P256(), p256ECPrivateKeyBefore, p256ECPrivateKeyAfter, raw)
	},
	marshalPrivDER: func(key any) ([]byte, error) {
		return marshalECDSAPrivDER(p256ECPrivateKeyBefore, p256ECPrivateKeyAfter, key)
	},
	verify: ecdsaDERVerifier(crypto.SHA256),
}

var ecdsaP384Ops = &traditionalOps{
	pubSize:     97,  // 0x04 || X(48) || Y(48)
	privSize:    48,  // scalar d (P-384 field size)
	privDERSize: 64,  // ECPrivateKey, draft-07 §4.2.2
	sigSize:     0,   // variable-length DER
	sigMaxSize:  104, // SEQUENCE { INTEGER (≤49 bytes) × 2 } per RFC 5912
	generate:    func(r io.Reader) (any, any, error) { return generateECDSA(elliptic.P384(), r) },
	parsePriv:   func(raw []byte) (any, error) { return parseECDSAPriv(elliptic.P384(), raw) },
	parsePub:    func(raw []byte) (any, error) { return parseECDSAPub(elliptic.P384(), raw) },
	marshalPriv: marshalECDSAPriv,
	marshalPub:  marshalECDSAPub,
	publicFrom:  ecdsaPublicFrom,
	sign:        ecdsaDERSigner(crypto.SHA384),

	parsePrivDER: func(raw []byte) (any, error) {
		return parseECDSAPrivDER(elliptic.P384(), p384ECPrivateKeyBefore, p384ECPrivateKeyAfter, raw)
	},
	marshalPrivDER: func(key any) ([]byte, error) {
		return marshalECDSAPrivDER(p384ECPrivateKeyBefore, p384ECPrivateKeyAfter, key)
	},
	verify: ecdsaDERVerifier(crypto.SHA384),
}

func ecdsaDERSigner(h crypto.Hash) func(priv any, mPrime []byte, r io.Reader) ([]byte, error) {
	return func(priv any, mPrime []byte, r io.Reader) ([]byte, error) {
		sk, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf(`compsig: expected *ecdsa.PrivateKey, got %T`, priv)
		}
		return dsig.SignECDSADER(sk, mPrime, h, r)
	}
}

func ecdsaDERVerifier(h crypto.Hash) func(pub any, mPrime, sig []byte) error {
	return func(pub any, mPrime, sig []byte) error {
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf(`compsig: expected *ecdsa.PublicKey, got %T`, pub)
		}
		return dsig.VerifyECDSADER(pk, mPrime, sig, h)
	}
}

func generateECDSA(curve elliptic.Curve, r io.Reader) (any, any, error) {
	if r == nil {
		r = rand.Reader
	}
	priv, err := ecdsa.GenerateKey(curve, r)
	if err != nil {
		return nil, nil, fmt.Errorf(`compsig: ecdsa keygen: %w`, err)
	}
	return priv, &priv.PublicKey, nil
}

func parseECDSAPriv(curve elliptic.Curve, raw []byte) (any, error) {
	sk, err := ecdsa.ParseRawPrivateKey(curve, raw)
	if err != nil {
		return nil, fmt.Errorf(`compsig: parse ecdsa priv: %w`, err)
	}
	return sk, nil
}

// Fixed byte sequences around d in a draft-07 ECPrivateKey (Table 3). The
// publicKey field is never present and the curve OID always is.
var (
	p256ECPrivateKeyBefore = []byte{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20}
	p256ECPrivateKeyAfter  = []byte{0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	p384ECPrivateKeyBefore = []byte{0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30}
	p384ECPrivateKeyAfter  = []byte{0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22}
)

// parseECDSAPrivDER decodes the draft-07 ECPrivateKey form. Anything that
// does not have exactly the Table 3 shape is rejected, as the draft requires.
func parseECDSAPrivDER(curve elliptic.Curve, before, after, raw []byte) (any, error) {
	dLen := (curve.Params().BitSize + 7) / 8
	if len(raw) != len(before)+dLen+len(after) ||
		!bytes.Equal(raw[:len(before)], before) ||
		!bytes.Equal(raw[len(before)+dLen:], after) {
		return nil, errors.New(`compsig: ecdsa priv is not a draft-07 ECPrivateKey`)
	}
	return parseECDSAPriv(curve, raw[len(before):len(before)+dLen])
}

func marshalECDSAPrivDER(before, after []byte, key any) ([]byte, error) {
	d, err := marshalECDSAPriv(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(before)+len(d)+len(after))
	out = append(out, before...)
	out = append(out, d...)
	return append(out, after...), nil
}

func parseECDSAPub(curve elliptic.Curve, raw []byte) (any, error) {
	pk, err := ecdsa.ParseUncompressedPublicKey(curve, raw)
	if err != nil {
		return nil, fmt.Errorf(`compsig: parse ecdsa pub: %w`, err)
	}
	return pk, nil
}

func marshalECDSAPriv(key any) ([]byte, error) {
	sk, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected *ecdsa.PrivateKey, got %T`, key)
	}
	return sk.Bytes()
}

func marshalECDSAPub(key any) ([]byte, error) {
	pk, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected *ecdsa.PublicKey, got %T`, key)
	}
	return pk.Bytes()
}

func ecdsaPublicFrom(priv any) (any, error) {
	sk, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected *ecdsa.PrivateKey, got %T`, priv)
	}
	return &sk.PublicKey, nil
}

// --- Traditional operations: Ed25519 (stdlib) ---

var ed25519Ops = &traditionalOps{
	pubSize:     ed25519.PublicKeySize, // 32
	privSize:    ed25519.SeedSize,      // 32
	sigSize:     ed25519.SignatureSize, // 64
	sigMaxSize:  ed25519.SignatureSize, // fixed
	generate:    generateEd25519,
	parsePriv:   parseEd25519Priv,
	parsePub:    parseEd25519Pub,
	marshalPriv: marshalEd25519Priv,
	marshalPub:  marshalEd25519Pub,
	publicFrom:  ed25519PublicFrom,
	sign:        ed25519Sign,
	verify:      ed25519Verify,
}

func generateEd25519(r io.Reader) (any, any, error) {
	if r == nil {
		r = rand.Reader
	}
	pub, priv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf(`compsig: ed25519 keygen: %w`, err)
	}
	return priv, pub, nil
}

func parseEd25519Priv(raw []byte) (any, error) {
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf(`compsig: ed25519 seed length %d, want %d`, len(raw), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func parseEd25519Pub(raw []byte) (any, error) {
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf(`compsig: ed25519 pub length %d, want %d`, len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(append([]byte(nil), raw...)), nil
}

func marshalEd25519Priv(key any) ([]byte, error) {
	sk, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed25519.PrivateKey, got %T`, key)
	}
	return append([]byte(nil), sk.Seed()...), nil
}

func marshalEd25519Pub(key any) ([]byte, error) {
	pk, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed25519.PublicKey, got %T`, key)
	}
	return append([]byte(nil), pk...), nil
}

func ed25519PublicFrom(priv any) (any, error) {
	sk, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed25519.PrivateKey, got %T`, priv)
	}
	pub, ok := sk.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New(`compsig: ed25519 public key type mismatch`)
	}
	return pub, nil
}

func ed25519Sign(priv any, mPrime []byte, _ io.Reader) ([]byte, error) {
	sk, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed25519.PrivateKey, got %T`, priv)
	}
	// Ed25519 is deterministic, so the caller-provided entropy source is
	// intentionally unused here.
	return ed25519.Sign(sk, mPrime), nil
}

func ed25519Verify(pub any, mPrime, sig []byte) error {
	pk, ok := pub.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf(`compsig: expected ed25519.PublicKey, got %T`, pub)
	}
	if !ed25519.Verify(pk, mPrime, sig) {
		return errors.New(`compsig: ed25519 signature invalid`)
	}
	return nil
}

// --- Traditional operations: Ed448 (cloudflare/circl) ---

var ed448Ops = &traditionalOps{
	pubSize:     ed448.PublicKeySize, // 57
	privSize:    ed448.SeedSize,      // 57
	sigSize:     ed448.SignatureSize, // 114
	sigMaxSize:  ed448.SignatureSize, // fixed
	generate:    generateEd448,
	parsePriv:   parseEd448Priv,
	parsePub:    parseEd448Pub,
	marshalPriv: marshalEd448Priv,
	marshalPub:  marshalEd448Pub,
	publicFrom:  ed448PublicFrom,
	sign:        ed448Sign,
	verify:      ed448Verify,
}

func generateEd448(r io.Reader) (any, any, error) {
	if r == nil {
		r = rand.Reader
	}
	pub, priv, err := ed448.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf(`compsig: ed448 keygen: %w`, err)
	}
	return priv, pub, nil
}

func parseEd448Priv(raw []byte) (any, error) {
	if len(raw) != ed448.SeedSize {
		return nil, fmt.Errorf(`compsig: ed448 seed length %d, want %d`, len(raw), ed448.SeedSize)
	}
	return ed448.NewKeyFromSeed(raw), nil
}

func parseEd448Pub(raw []byte) (any, error) {
	if len(raw) != ed448.PublicKeySize {
		return nil, fmt.Errorf(`compsig: ed448 pub length %d, want %d`, len(raw), ed448.PublicKeySize)
	}
	return ed448.PublicKey(append([]byte(nil), raw...)), nil
}

func marshalEd448Priv(key any) ([]byte, error) {
	sk, ok := key.(ed448.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed448.PrivateKey, got %T`, key)
	}
	return sk.Seed(), nil
}

func marshalEd448Pub(key any) ([]byte, error) {
	pk, ok := key.(ed448.PublicKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed448.PublicKey, got %T`, key)
	}
	return append([]byte(nil), pk...), nil
}

func ed448PublicFrom(priv any) (any, error) {
	sk, ok := priv.(ed448.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed448.PrivateKey, got %T`, priv)
	}
	pub, ok := sk.Public().(ed448.PublicKey)
	if !ok {
		return nil, errors.New(`compsig: ed448 public type mismatch`)
	}
	return pub, nil
}

func ed448Sign(priv any, mPrime []byte, _ io.Reader) ([]byte, error) {
	sk, ok := priv.(ed448.PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected ed448.PrivateKey, got %T`, priv)
	}
	// Ed448 is deterministic in this construction, so r is intentionally
	// unused. circl Ed448 also requires the context to be empty here.
	return ed448.Sign(sk, mPrime, ""), nil
}

func ed448Verify(pub any, mPrime, sig []byte) error {
	pk, ok := pub.(ed448.PublicKey)
	if !ok {
		return fmt.Errorf(`compsig: expected ed448.PublicKey, got %T`, pub)
	}
	if !ed448.Verify(pk, mPrime, sig, "") {
		return errors.New(`compsig: ed448 signature invalid`)
	}
	return nil
}
