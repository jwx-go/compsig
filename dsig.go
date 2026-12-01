package compsig

import (
	"errors"
	"fmt"
	"io"

	"github.com/lestrrat-go/jwx/v4/jws/jwsbb"
)

// compSigDsig implements dsig.Signer and dsig.Verifier for one composite
// algorithm variant. It operates on raw *PrivateKey / *PublicKey values
// (higher-level jwk.Key unwrapping happens in signer.go / verifier.go).
//
// Sign computes the M' representative, signs it with both components, and
// concatenates. Verify splits at the fixed ML-DSA boundary and requires both
// component verifications to succeed.
type compSigDsig struct {
	info *algInfo
}

func (d *compSigDsig) Sign(key any, payload []byte, r io.Reader) ([]byte, error) {
	sk, err := d.extractPrivate(key)
	if err != nil {
		return nil, err
	}

	return d.signComponents(sk, composeMessage(d.info, payload), r)
}

// signComponents signs mPrime with both components and concatenates the
// signatures. It is separate from Sign so tests can produce signatures over
// the legacy message form.
func (d *compSigDsig) signComponents(sk *PrivateKey, mPrime []byte, r io.Reader) ([]byte, error) {
	// ML-DSA component: dispatch through jwsbb.SignWithOpts so that whichever
	// implementation is registered receives ctx=Label, as required by
	// RFC 10073 §3.2 (draft-ietf-jose-pq-composite-sigs-07 §4). The plain jwsbb.Sign path
	// carries no opts, hard-codes ctx="", and would silently produce
	// signatures that no spec-compliant implementation accepts.
	//
	// mldsaSignInput picks the key and options shape the registered
	// implementation expects; see mldsakey_go127.go.
	mldsaKey, mldsaOpts, err := mldsaSignInput(sk.mldsa, d.info.mldsaAlgName, string(d.info.label))
	if err != nil {
		return nil, fmt.Errorf(`compsig: ml-dsa sign: %w`, err)
	}
	mldsaSig, err := jwsbb.SignWithOpts(mldsaKey, d.info.mldsaAlgName, mPrime, mldsaOpts, r)
	if err != nil {
		return nil, fmt.Errorf(`compsig: ml-dsa sign: %w`, err)
	}
	if len(mldsaSig) != d.info.mldsaSigSize {
		return nil, fmt.Errorf(`compsig: ml-dsa sign returned %d bytes, want %d`, len(mldsaSig), d.info.mldsaSigSize)
	}

	// Traditional component: always pass the caller's entropy source through.
	// Randomized variants such as ECDSA must consume it; deterministic variants
	// such as Ed25519 and Ed448 document that they intentionally ignore it.
	tradSig, err := d.info.trad.sign(sk.trad, mPrime, r)
	if err != nil {
		return nil, fmt.Errorf(`compsig: traditional sign: %w`, err)
	}

	out := make([]byte, 0, len(mldsaSig)+len(tradSig))
	out = append(out, mldsaSig...)
	out = append(out, tradSig...)
	return out, nil
}

func (d *compSigDsig) Verify(key any, payload, signature []byte) error {
	pk, err := d.extractPublic(key)
	if err != nil {
		return err
	}
	if len(signature) < d.info.mldsaSigSize {
		return fmt.Errorf(`compsig: signature length %d shorter than ml-dsa minimum %d`, len(signature), d.info.mldsaSigSize)
	}

	mldsaSig := signature[:d.info.mldsaSigSize]
	tradSig := signature[d.info.mldsaSigSize:]

	// Defense-in-depth gate on the trailing component length. Every
	// in-tree traditional verifier rejects wrong-length input, but
	// without this gate a future variant whose verifier ignores
	// trailing bytes would let `mldsaSig || tradSig || JUNK` verify
	// and amplify a forgery. See traditionalOps.sigSize/sigMaxSize.
	if d.info.trad.sigSize > 0 {
		// Fixed-length variant (Ed25519, Ed448).
		if len(tradSig) != d.info.trad.sigSize {
			return fmt.Errorf(`compsig: traditional signature length %d does not match expected %d for %s`, len(tradSig), d.info.trad.sigSize, d.info.name)
		}
	} else {
		// Variable-length DER (ECDSA-P256, ECDSA-P384).
		if len(tradSig) == 0 {
			return fmt.Errorf(`compsig: traditional signature is empty for %s`, d.info.name)
		}
		if d.info.trad.sigMaxSize > 0 && len(tradSig) > d.info.trad.sigMaxSize {
			return fmt.Errorf(`compsig: traditional signature length %d exceeds maximum %d for %s`, len(tradSig), d.info.trad.sigMaxSize, d.info.name)
		}
	}

	err = d.verifyComponents(pk, composeMessage(d.info, payload), mldsaSig, tradSig)
	if err == nil {
		return nil
	}
	if !pk.legacyBase64URL && !legacyBase64URLVerification.Load() {
		return err
	}
	// Opt-in: signatures from compsig in v4.0.x and earlier cover base64url(M'). The
	// raw error is the one reported, since raw M' is the conformant form.
	if legacyErr := d.verifyComponents(pk, composeLegacyMessage(d.info, payload), mldsaSig, tradSig); legacyErr != nil {
		return err
	}
	return nil
}

// verifyComponents checks both component signatures over mPrime.
func (d *compSigDsig) verifyComponents(pk *PublicKey, mPrime, mldsaSig, tradSig []byte) error {
	// Same ctx=Label as Sign — see Sign for the rationale.
	mldsaKey, mldsaOpts, err := mldsaVerifyInput(pk.mldsa, d.info.mldsaAlgName, string(d.info.label))
	if err != nil {
		return fmt.Errorf(`compsig: ml-dsa verify: %w`, err)
	}
	if err := jwsbb.VerifyWithOpts(mldsaKey, d.info.mldsaAlgName, mPrime, mldsaSig, mldsaOpts); err != nil {
		return fmt.Errorf(`compsig: ml-dsa verify: %w`, err)
	}
	if err := d.info.trad.verify(pk.trad, mPrime, tradSig); err != nil {
		return fmt.Errorf(`compsig: traditional verify: %w`, err)
	}
	return nil
}

func (d *compSigDsig) extractPrivate(key any) (*PrivateKey, error) {
	sk, ok := key.(*PrivateKey)
	if !ok {
		return nil, fmt.Errorf(`compsig: expected *compsig.PrivateKey for %s, got %T`, d.info.name, key)
	}
	if sk.info != d.info {
		return nil, fmt.Errorf(`compsig: private key alg %s does not match signer %s`, sk.info.name, d.info.name)
	}
	return sk, nil
}

func (d *compSigDsig) extractPublic(key any) (*PublicKey, error) {
	switch k := key.(type) {
	case *PublicKey:
		if k.info != d.info {
			return nil, fmt.Errorf(`compsig: public key alg %s does not match verifier %s`, k.info.name, d.info.name)
		}
		return k, nil
	case *PrivateKey:
		if k.info != d.info {
			return nil, fmt.Errorf(`compsig: private key alg %s does not match verifier %s`, k.info.name, d.info.name)
		}
		return k.Public(), nil
	default:
		return nil, fmt.Errorf(`compsig: expected *compsig.PublicKey for %s, got %T`, d.info.name, key)
	}
}

// Sentinel error used when jwk.Key unwrapping fails before even reaching the
// dsig layer. Kept separate so that signer.go / verifier.go can produce a
// consistent error shape.
var errUnsupportedKey = errors.New(`compsig: unsupported key type`)
