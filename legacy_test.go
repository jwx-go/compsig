package compsig

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"
)

// legacySign produces a JWS the way compsig v4.0.x and earlier did: both
// components sign base64url(M') instead of the raw M'.
func legacySign(t *testing.T, info *algInfo, sk *PrivateKey, payload []byte) []byte {
	t.Helper()
	// Sign normally to get a correctly shaped JWS, then swap the signature.
	signed, err := jws.Sign(payload, jws.WithKey(info.alg, sk))
	require.NoError(t, err)
	parts := strings.Split(string(signed), ".")
	require.Len(t, parts, 3)

	d := &compSigDsig{info: info}
	sig, err := d.signComponents(sk, composeLegacyMessage(info, []byte(parts[0]+"."+parts[1])), rand.Reader)
	require.NoError(t, err)
	return []byte(parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig))
}

func TestVerifyRejectsLegacySignatureByDefault(t *testing.T) {
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			sk, err := GenerateKey(info.alg)
			require.NoError(t, err)
			legacy := legacySign(t, info, sk, []byte("old token"))

			_, err = jws.Verify(legacy, jws.WithKey(info.alg, sk.Public()))
			require.Error(t, err, "legacy form must not verify unless opted in")
		})
	}
}

func TestVerifyAcceptsLegacySignatureWithPublicKeyOptIn(t *testing.T) {
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			sk, err := GenerateKey(info.alg)
			require.NoError(t, err)
			legacy := legacySign(t, info, sk, []byte("old token"))

			pub := sk.Public()
			got, err := jws.Verify(legacy, jws.WithKey(info.alg, pub.AllowLegacyBase64URL()))
			require.NoError(t, err)
			require.Equal(t, "old token", string(got))

			// The opt-in is per returned key and does not mutate pub.
			_, err = jws.Verify(legacy, jws.WithKey(info.alg, pub))
			require.Error(t, err)
		})
	}
}

func TestVerifyAcceptsLegacySignatureWithGlobalOptIn(t *testing.T) {
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			sk, err := GenerateKey(info.alg)
			require.NoError(t, err)
			legacy := legacySign(t, info, sk, []byte("old token"))

			SetLegacyBase64URLVerification(true)
			t.Cleanup(func() { SetLegacyBase64URLVerification(false) })

			_, err = jws.Verify(legacy, jws.WithKey(info.alg, sk.Public()))
			require.NoError(t, err)
		})
	}
}

// With legacy verification on, new (raw) signatures still verify, and
// tampering is still caught under either form.
func TestLegacyOptInKeepsRawVerificationAndRejectsTampering(t *testing.T) {
	info, ok := lookupAlgInfoByName("ML-DSA-44-ES256")
	require.True(t, ok)
	sk, err := GenerateKey(info.alg)
	require.NoError(t, err)
	pub := sk.Public().AllowLegacyBase64URL()

	raw, err := jws.Sign([]byte("new token"), jws.WithKey(info.alg, sk))
	require.NoError(t, err)
	_, err = jws.Verify(raw, jws.WithKey(info.alg, pub))
	require.NoError(t, err)

	legacy := legacySign(t, info, sk, []byte("old token"))
	parts := strings.Split(string(legacy), ".")
	other := base64.RawURLEncoding.EncodeToString([]byte("other token"))
	_, err = jws.Verify([]byte(parts[0]+"."+other+"."+parts[2]), jws.WithKey(info.alg, pub))
	require.Error(t, err)
}

// Sign always emits the raw form: each component verifies over raw M' and
// does not verify over the legacy form.
func TestSignProducesRawMessageRepresentative(t *testing.T) {
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			sk, err := GenerateKey(info.alg)
			require.NoError(t, err)
			d := &compSigDsig{info: info}
			payload := []byte("sign side check")

			sig, err := d.Sign(sk, payload, rand.Reader)
			require.NoError(t, err)
			mldsaSig, tradSig := sig[:info.mldsaSigSize], sig[info.mldsaSigSize:]
			pub := sk.Public()

			require.NoError(t, d.verifyComponents(pub, composeMessage(info, payload), mldsaSig, tradSig))
			require.Error(t, d.verifyComponents(pub, composeLegacyMessage(info, payload), mldsaSig, tradSig))
		})
	}
}
