package compsig

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Known Answer Tests for the message representative M'.
//
// Two layers:
//
//   - TestComposeMessageKAT pins the raw M' bytes for a fixed payload, one
//     entry per variant, including the two variants draft-07 dropped.
//   - TestComposeMessageDraft07AppendixA1 checks composeMessage against the
//     raw_message_representative published in draft-ietf-jose-pq-composite-
//     sigs-07 Appendix A.1, which is the independent source of truth.
//     testdata/draft07_appendix_a1.json holds those vectors verbatim.
//
// End-to-end verification of the A.1 JWS signatures lives in
// draft07_kat_test.go.

const katComposePayload = "XCUT-009 KAT payload"

// katComposeExpected is the hex of the raw M' (Prefix || Label || 0x00 ||
// PH(M)) that composeMessage must return for katComposePayload.
var katComposeExpected = map[string]string{
	"ML-DSA-44-ES256":   "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534134342d45434453412d503235362d53484132353600a20c0a309d94872c7e23fdbf9c191f22962fc1de51445802b2c5d10f5885ae59",
	"ML-DSA-65-ES256":   "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d53484135313200efb692d51f4fcefea27df38a32fba3d6ce91f76c6da4f601573a99de6135772b8b940148038385afde60cb92fac27690de9c27377d4d83c51c15f2dd7769e327",
	"ML-DSA-65-ES384":   "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503338342d53484135313200efb692d51f4fcefea27df38a32fba3d6ce91f76c6da4f601573a99de6135772b8b940148038385afde60cb92fac27690de9c27377d4d83c51c15f2dd7769e327",
	"ML-DSA-87-ES384":   "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534138372d45434453412d503338342d53484135313200efb692d51f4fcefea27df38a32fba3d6ce91f76c6da4f601573a99de6135772b8b940148038385afde60cb92fac27690de9c27377d4d83c51c15f2dd7769e327",
	"ML-DSA-44-Ed25519": "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534134342d456432353531392d53484135313200efb692d51f4fcefea27df38a32fba3d6ce91f76c6da4f601573a99de6135772b8b940148038385afde60cb92fac27690de9c27377d4d83c51c15f2dd7769e327",
	"ML-DSA-65-Ed25519": "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d456432353531392d53484135313200efb692d51f4fcefea27df38a32fba3d6ce91f76c6da4f601573a99de6135772b8b940148038385afde60cb92fac27690de9c27377d4d83c51c15f2dd7769e327",
	"ML-DSA-87-Ed448":   "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534138372d45643434382d5348414b453235360064d71971e77ab9c098d1bb37e8d2ee83496448d94090666bc0eebc6c0d4e707166fe9495938d3b979952a10390816f1d8d2bbcc05c4a50d8ffe97ff2c7e3f95b",
}

func TestComposeMessageKAT(t *testing.T) {
	require.Len(t, katComposeExpected, len(compSigAlgs), "one KAT entry per variant")
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			want, ok := katComposeExpected[info.name]
			require.True(t, ok, "missing katComposeExpected entry for %s", info.name)
			got := hex.EncodeToString(composeMessage(info, []byte(katComposePayload)))
			require.Equal(t, want, got, "raw M' mismatch for %s", info.name)
		})
	}
}

type draft07Vector struct {
	Alg       string `json:"alg"`
	JWS       string `json:"jws"`
	RawMPrime string `json:"raw_message_representative"`
}

func loadDraft07Vectors(t *testing.T) []draft07Vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/draft07_appendix_a1.json")
	require.NoError(t, err)
	var vs []draft07Vector
	require.NoError(t, json.Unmarshal(raw, &vs))
	require.NotEmpty(t, vs)
	return vs
}

func TestComposeMessageDraft07AppendixA1(t *testing.T) {
	for _, v := range loadDraft07Vectors(t) {
		t.Run(v.Alg, func(t *testing.T) {
			info, ok := lookupAlgInfoByName(v.Alg)
			require.True(t, ok)

			parts := strings.Split(v.JWS, ".")
			require.Len(t, parts, 3)
			signingInput := []byte(parts[0] + "." + parts[1])

			want, err := hex.DecodeString(v.RawMPrime)
			require.NoError(t, err)
			require.Equal(t, want, composeMessage(info, signingInput))
		})
	}
}

// TestComposeMessageDraft07AppendixA1HashesMatch guards the test data itself:
// the PH(M) tail of each published M' must be the digest of the signing input.
func TestComposeMessageDraft07AppendixA1HashesMatch(t *testing.T) {
	for _, v := range loadDraft07Vectors(t) {
		t.Run(v.Alg, func(t *testing.T) {
			parts := strings.Split(v.JWS, ".")
			signingInput := []byte(parts[0] + "." + parts[1])
			mPrime, err := hex.DecodeString(v.RawMPrime)
			require.NoError(t, err)

			var digest []byte
			if v.Alg == "ML-DSA-44-ES256" {
				d := sha256.Sum256(signingInput)
				digest = d[:]
			} else {
				d := sha512.Sum512(signingInput)
				digest = d[:]
			}
			require.Equal(t, digest, mPrime[len(mPrime)-len(digest):])
			require.Equal(t, byte(0x00), mPrime[len(mPrime)-len(digest)-1], "ctx length byte")
		})
	}
}
