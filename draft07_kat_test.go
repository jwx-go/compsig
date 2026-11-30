package compsig_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"
)

// Known Answer Tests from draft-ietf-jose-pq-composite-sigs-07 Appendix A.1
// (JOSE). testdata/draft07_appendix_a1.json holds the five figures verbatim
// (alg, JWK with pub and priv, compact JWS, raw M'). The draft covers every
// algorithm it lists, so ML-DSA-65-Ed25519 and ML-DSA-87-Ed448, which
// draft-07 dropped, have no vector here; they are covered by the round-trip
// tests and the pinned M' in kat_test.go.
//
// ML-DSA signing is randomized, so these are verify-only: a conforming
// verifier must accept the draft's signatures. Before the raw-M' fix every
// one of them was rejected.

type draft07Figure struct {
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
	JWS string          `json:"jws"`
}

func loadDraft07Figures(t *testing.T) []draft07Figure {
	t.Helper()
	raw, err := os.ReadFile("testdata/draft07_appendix_a1.json")
	require.NoError(t, err)
	var figs []draft07Figure
	require.NoError(t, json.Unmarshal(raw, &figs))
	require.Len(t, figs, 5)
	return figs
}

func figureAlg(t *testing.T, name string) jwa.SignatureAlgorithm {
	t.Helper()
	alg, ok := jwa.LookupSignatureAlgorithm(name)
	require.True(t, ok, "algorithm %s must be registered", name)
	return alg
}

// figureKeys returns the draft's JWK as parsed, the raw pub bytes, and the
// raw priv bytes (the draft-07 SerializePrivateKey form).
func figureKeys(t *testing.T, fig draft07Figure) (jwk.Key, []byte, []byte) {
	t.Helper()
	key, err := jwk.ParseKey(fig.JWK)
	require.NoError(t, err)
	pubV, ok := key.Field(jwk.AKPPubKey)
	require.True(t, ok)
	privV, ok := key.Field(jwk.AKPPrivKey)
	require.True(t, ok)
	return key, pubV.([]byte), privV.([]byte)
}

func TestDraft07AppendixA1VerifyWithRawPublicKey(t *testing.T) {
	for _, fig := range loadDraft07Figures(t) {
		t.Run(fig.Alg, func(t *testing.T) {
			alg := figureAlg(t, fig.Alg)
			_, pubBytes, _ := figureKeys(t, fig)
			pub, err := compsig.NewPublicKey(alg, pubBytes)
			require.NoError(t, err)

			payload, err := jws.Verify([]byte(fig.JWS), jws.WithKey(alg, pub))
			require.NoError(t, err)
			require.Equal(t, "It's a dangerous business, Frodo, going out your door.", string(payload))
		})
	}
}

func TestDraft07AppendixA1VerifyWithJWK(t *testing.T) {
	for _, fig := range loadDraft07Figures(t) {
		t.Run(fig.Alg, func(t *testing.T) {
			alg := figureAlg(t, fig.Alg)
			key, _, _ := figureKeys(t, fig)
			pubJWK, err := key.PublicKey()
			require.NoError(t, err)

			_, err = jws.Verify([]byte(fig.JWS), jws.WithKey(alg, pubJWK))
			require.NoError(t, err)
		})
	}
}

func TestDraft07AppendixA1RejectsTamperedPayload(t *testing.T) {
	for _, fig := range loadDraft07Figures(t) {
		t.Run(fig.Alg, func(t *testing.T) {
			alg := figureAlg(t, fig.Alg)
			_, pubBytes, _ := figureKeys(t, fig)
			pub, err := compsig.NewPublicKey(alg, pubBytes)
			require.NoError(t, err)

			parts := strings.Split(fig.JWS, ".")
			// Flip one character of the payload segment.
			tampered := []byte(parts[1])
			if tampered[0] == 'A' {
				tampered[0] = 'B'
			} else {
				tampered[0] = 'A'
			}
			bad := parts[0] + "." + string(tampered) + "." + parts[2]
			_, err = jws.Verify([]byte(bad), jws.WithKey(alg, pub))
			require.Error(t, err)
		})
	}
}

// The draft's priv value is the 32-byte seed followed by an ECPrivateKey (for
// the ECDSA variants). NewPrivateKey must accept it, derive the draft's pub,
// and MarshalDraftBinary must reproduce it byte for byte.
func TestDraft07AppendixA1PrivateKeyForm(t *testing.T) {
	for _, fig := range loadDraft07Figures(t) {
		t.Run(fig.Alg, func(t *testing.T) {
			alg := figureAlg(t, fig.Alg)
			_, pubBytes, privBytes := figureKeys(t, fig)

			sk, err := compsig.NewPrivateKey(alg, privBytes)
			require.NoError(t, err)

			derived, err := sk.Public().MarshalBinary()
			require.NoError(t, err)
			require.Equal(t, pubBytes, derived)

			back, err := sk.MarshalDraftBinary()
			require.NoError(t, err)
			require.Equal(t, privBytes, back)
		})
	}
}

// A key built from the draft's JWK (including its priv) must also sign
// something the draft's own public key verifies.
func TestDraft07AppendixA1SignWithDraftJWK(t *testing.T) {
	for _, fig := range loadDraft07Figures(t) {
		t.Run(fig.Alg, func(t *testing.T) {
			alg := figureAlg(t, fig.Alg)
			key, pubBytes, _ := figureKeys(t, fig)

			signed, err := jws.Sign([]byte("sign with the draft key"), jws.WithKey(alg, key))
			require.NoError(t, err)

			pub, err := compsig.NewPublicKey(alg, pubBytes)
			require.NoError(t, err)
			_, err = jws.Verify(signed, jws.WithKey(alg, pub))
			require.NoError(t, err)
		})
	}
}
