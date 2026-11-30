package compsig_test

import (
	"testing"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

// Sizes of the ECDSA private-key component and of the whole composite private
// key in each serialization.
var privSizes = map[string]struct{ raw, draft int }{
	"ML-DSA-44-ES256": {32 + 32, 32 + 51},
	"ML-DSA-65-ES256": {32 + 32, 32 + 51},
	"ML-DSA-65-ES384": {32 + 48, 32 + 64},
	"ML-DSA-87-ES384": {32 + 48, 32 + 64},
}

func TestMarshalBinaryStaysRawScalar(t *testing.T) {
	for name, sizes := range privSizes {
		t.Run(name, func(t *testing.T) {
			alg, ok := jwa.LookupSignatureAlgorithm(name)
			require.True(t, ok)
			sk, err := compsig.GenerateKey(alg)
			require.NoError(t, err)

			raw, err := sk.MarshalBinary()
			require.NoError(t, err)
			require.Len(t, raw, sizes.raw, "MarshalBinary shape must not change")

			draft, err := sk.MarshalDraftBinary()
			require.NoError(t, err)
			require.Len(t, draft, sizes.draft)
			require.Equal(t, raw[:32], draft[:32], "same ML-DSA seed")
		})
	}
}

func TestNewPrivateKeyAcceptsRawAndECPrivateKey(t *testing.T) {
	for name := range privSizes {
		t.Run(name, func(t *testing.T) {
			alg, _ := jwa.LookupSignatureAlgorithm(name)
			sk, err := compsig.GenerateKey(alg)
			require.NoError(t, err)

			raw, err := sk.MarshalBinary()
			require.NoError(t, err)
			draft, err := sk.MarshalDraftBinary()
			require.NoError(t, err)

			fromRaw, err := compsig.NewPrivateKey(alg, raw)
			require.NoError(t, err)
			fromDraft, err := compsig.NewPrivateKey(alg, draft)
			require.NoError(t, err)
			require.True(t, sk.Equal(fromRaw))
			require.True(t, sk.Equal(fromDraft))
		})
	}
}

func TestNewPrivateKeyRejectsMalformedECPrivateKey(t *testing.T) {
	alg := compsig.MLDSA44ES256()
	sk, err := compsig.GenerateKey(alg)
	require.NoError(t, err)
	draft, err := sk.MarshalDraftBinary()
	require.NoError(t, err)

	for name, mutate := range map[string]func(b []byte){
		"bad header byte": func(b []byte) { b[32] ^= 0x01 },
		"bad curve OID":   func(b []byte) { b[len(b)-1] ^= 0x01 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := append([]byte(nil), draft...)
			mutate(bad)
			_, err := compsig.NewPrivateKey(alg, bad)
			require.Error(t, err)
		})
	}

	// An ECPrivateKey with the optional publicKey field has another length
	// and is rejected as a whole.
	_, err = compsig.NewPrivateKey(alg, append(append([]byte(nil), draft...), make([]byte, 70)...))
	require.Error(t, err)
}

// The JWK "priv" field carries the draft-07 form, and JWKs holding the
// older raw form still load.
func TestJWKPrivFieldUsesDraftFormAndAcceptsOldForm(t *testing.T) {
	alg := compsig.MLDSA65ES256()
	sk, err := compsig.GenerateKey(alg)
	require.NoError(t, err)

	key, err := jwk.Import[jwk.Key](sk)
	require.NoError(t, err)
	privV, ok := key.Field(jwk.AKPPrivKey)
	require.True(t, ok)
	require.Len(t, privV.([]byte), privSizes["ML-DSA-65-ES256"].draft)

	// Old-form JWK: replace priv with the raw scalar form.
	raw, err := sk.MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AKPPrivKey, raw))

	got, err := jwk.Export[*compsig.PrivateKey](key)
	require.NoError(t, err)
	require.True(t, sk.Equal(got))
}
