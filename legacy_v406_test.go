package compsig_test

import (
	"encoding/base64"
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

type legacyV406Figure struct {
	Algorithm string          `json:"algorithm"`
	Payload   string          `json:"payload"`
	Compact   string          `json:"compact"`
	PublicKey string          `json:"public_key"`
	PublicJWK json.RawMessage `json:"public_jwk"`
}

func loadLegacyV406Figure(t *testing.T) legacyV406Figure {
	t.Helper()
	raw, err := os.ReadFile("testdata/legacy-v406-es384.json")
	require.NoError(t, err)
	var figures []legacyV406Figure
	require.NoError(t, json.Unmarshal(raw, &figures))
	require.Len(t, figures, 1)
	return figures[0]
}

func TestLegacyV406ProducerArtifact(t *testing.T) {
	figure := loadLegacyV406Figure(t)
	alg, ok := jwa.LookupSignatureAlgorithm(figure.Algorithm)
	require.True(t, ok)
	publicKeyBytes, err := base64.StdEncoding.DecodeString(figure.PublicKey)
	require.NoError(t, err)
	publicKey, err := compsig.NewPublicKey(alg, publicKeyBytes)
	require.NoError(t, err)

	_, err = jws.Verify([]byte(figure.Compact), jws.WithKey(alg, publicKey))
	require.Error(t, err, "v4.0.6 signatures must require explicit legacy verification")

	got, err := jws.Verify([]byte(figure.Compact), jws.WithKey(alg, publicKey.AllowLegacyBase64URL()))
	require.NoError(t, err)
	require.Equal(t, figure.Payload, string(got))

	parsed, err := jwk.ParseKey(figure.PublicJWK)
	require.NoError(t, err)
	exported, err := jwk.Export[*compsig.PublicKey](parsed)
	require.NoError(t, err)
	_, err = jws.Verify([]byte(figure.Compact), jws.WithKey(alg, exported))
	require.Error(t, err, "JWK verification must also require explicit legacy verification")

	compsig.SetLegacyBase64URLVerification(true)
	t.Cleanup(func() { compsig.SetLegacyBase64URLVerification(false) })
	got, err = jws.Verify([]byte(figure.Compact), jws.WithKey(alg, exported))
	require.NoError(t, err)
	require.Equal(t, figure.Payload, string(got))

	parts := strings.Split(figure.Compact, ".")
	require.Len(t, parts, 3)
	tamperedPayload := []byte(parts[1])
	if tamperedPayload[0] == 'A' {
		tamperedPayload[0] = 'B'
	} else {
		tamperedPayload[0] = 'A'
	}
	tampered := parts[0] + "." + string(tamperedPayload) + "." + parts[2]
	_, err = jws.Verify([]byte(tampered), jws.WithKey(alg, exported))
	require.Error(t, err, "legacy opt-in must still reject a changed payload")
}
