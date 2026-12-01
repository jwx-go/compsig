package compsig

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestComposeMessageRaw pins the construction from RFC 10073 §3.2 and
// draft-ietf-jose-pq-composite-sigs-07 §4: M' is the raw byte string
// Prefix || Label || 0x00 || PH(M), with no base64url step. v4.0.x and
// earlier base64url-encoded it (a leftover of draft -00 to -02) and so were
// not interoperable.
func TestComposeMessageRaw(t *testing.T) {
	payload := []byte("raw M' regression payload")
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			got := composeMessage(info, payload)

			ph := info.prehash(payload)
			want := make([]byte, 0, len(Prefix)+len(info.label)+1+len(ph))
			want = append(want, Prefix...)
			want = append(want, info.label...)
			want = append(want, 0x00)
			want = append(want, ph...)
			require.True(t, bytes.Equal(want, got), "M' must be Prefix || Label || 0x00 || PH(M)")

			// The 0x00 context-length byte is what keeps the raw and legacy
			// forms from colliding: it is not a base64url character.
			require.Contains(t, got, byte(0x00))
		})
	}
}

// TestComposeLegacyMessageBase64URL pins the v4.0.x and earlier form used only
// by the opt-in legacy verifier.
func TestComposeLegacyMessageBase64URL(t *testing.T) {
	payload := []byte("legacy M' payload")
	for _, info := range compSigAlgs {
		t.Run(info.name, func(t *testing.T) {
			legacy := composeLegacyMessage(info, payload)
			decoded, err := base64.RawURLEncoding.DecodeString(string(legacy))
			require.NoError(t, err, "legacy M' must be unpadded base64url")
			require.True(t, bytes.Equal(composeMessage(info, payload), decoded))
			require.NotContains(t, legacy, byte(0x00))
		})
	}
}
