package compsig

import (
	"encoding/base64"
	"sync/atomic"
)

// composeMessage builds the message representative M' per RFC 10073 §3.2, as
// used by draft-ietf-jose-pq-composite-sigs-07 §4:
//
//	M' := Prefix || Label || len(ctx) || ctx || PH(M)
//
// where Prefix is the fixed ASCII constant "CompositeAlgorithmSignatures2025",
// Label is the per-algorithm domain separator, ctx is the application context
// (always empty for JOSE, so the length byte is 0x00), and PH(M) is the
// per-algorithm pre-hash of the JWS signing input. The result is the raw
// byte string. Both component signers sign exactly these bytes.
func composeMessage(info *algInfo, msg []byte) []byte {
	ph := info.prehash(msg)
	raw := make([]byte, 0, len(Prefix)+len(info.label)+1+len(ph))
	raw = append(raw, Prefix...)
	raw = append(raw, info.label...)
	raw = append(raw, 0x00)
	raw = append(raw, ph...)
	return raw
}

// composeLegacyMessage returns the form compsig signed in v4.0.x and earlier, which
// followed the base64url Encode step of draft-ietf-jose-pq-composite-sigs
// -00 to -02: unpadded base64url ASCII of composeMessage's output. It is used
// only to verify old signatures, and only when legacy verification is
// enabled. The two forms cannot be confused: the raw form always contains the
// 0x00 length byte, which is not in the base64url alphabet.
func composeLegacyMessage(info *algInfo, msg []byte) []byte {
	raw := composeMessage(info, msg)
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(encoded, raw)
	return encoded
}

var legacyBase64URLVerification atomic.Bool

// SetLegacyBase64URLVerification turns process-wide legacy verification on or
// off. It is off by default.
//
// compsig in v4.0.x and earlier signed base64url(M') instead of the raw M' that
// draft-ietf-jose-pq-composite-sigs-07 and RFC 10073 specify. With legacy
// verification on, a signature that fails the raw check is checked again
// against the old form, so tokens issued by older releases keep verifying.
// Both components must verify under the same form. Signing always uses the
// raw form regardless of this setting.
//
// Turning it on weakens strict conformance, so enable it only while old
// tokens are still in circulation. To limit it to one key, use
// (*PublicKey).AllowLegacyBase64URL instead.
func SetLegacyBase64URLVerification(enabled bool) {
	legacyBase64URLVerification.Store(enabled)
}
