package jwt

import (
	"encoding/base64"
	"errors"
	"fmt"

	"filippo.io/mldsa"
	"github.com/golang-jwt/jwt/v5"
)

// akpKeyType is the JWK key type for ML-DSA public keys (RFC 9964, Section 3).
const akpKeyType = "AKP"

// signingMethodMLDSA verifies JWS signatures made with pure ML-DSA (FIPS 204) as
// registered for JOSE by RFC 9964. golang-jwt adds ML-DSA only for Go 1.27 builds, so
// the validator carries its own method that also works with older toolchains.
type signingMethodMLDSA struct {
	name   string
	params mldsa.Parameters
}

var mldsaSigningMethods = map[string]*signingMethodMLDSA{
	"ML-DSA-44": {name: "ML-DSA-44", params: mldsa.MLDSA44()},
	"ML-DSA-65": {name: "ML-DSA-65", params: mldsa.MLDSA65()},
	"ML-DSA-87": {name: "ML-DSA-87", params: mldsa.MLDSA87()},
}

// SigningMethodMLDSA65 signs and verifies with ML-DSA-65, the FIPS 204 parameter set for NIST
// security category 3. Keys are *mldsa.PrivateKey and *mldsa.PublicKey.
var SigningMethodMLDSA65 jwt.SigningMethod = mldsaSigningMethods["ML-DSA-65"]

func init() {
	for alg, method := range mldsaSigningMethods {
		jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return method })
	}
}

// Alg returns the JOSE algorithm name, e.g. "ML-DSA-65".
func (m *signingMethodMLDSA) Alg() string {
	return m.name
}

// Verify checks sig over signingString. RFC 9964, Section 5 requires an empty
// context, so a signature made with any other context does not verify.
func (m *signingMethodMLDSA) Verify(signingString string, sig []byte, key interface{}) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub == nil {
		return jwt.ErrInvalidKeyType
	}
	if pub.Parameters() != m.params {
		return jwt.ErrInvalidKey
	}
	if err := mldsa.Verify(pub, []byte(signingString), sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// Sign signs signingString with an empty context.
func (m *signingMethodMLDSA) Sign(signingString string, key interface{}) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok || priv == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	if priv.PublicKey().Parameters() != m.params {
		return nil, jwt.ErrInvalidKey
	}
	return priv.Sign(nil, []byte(signingString), nil)
}

var errAKPAlgMismatch = errors.New("AKP key algorithm does not match the token algorithm")

// getPublicKeyFromAKP parses an ML-DSA public key from an AKP JWK. RFC 9964 binds
// an AKP key to the single algorithm named in its required "alg" member, so the
// key is only returned for a token signed with that algorithm.
func getPublicKeyFromAKP(jwk JSONWebKey, tokenAlg string) (*mldsa.PublicKey, error) {
	if jwk.Alg != tokenAlg {
		return nil, errAKPAlgMismatch
	}

	method, ok := mldsaSigningMethods[jwk.Alg]
	if !ok {
		return nil, fmt.Errorf("unsupported AKP algorithm %q", jwk.Alg)
	}

	pub, err := base64.RawURLEncoding.Strict().DecodeString(jwk.Pub)
	if err != nil {
		return nil, fmt.Errorf("decode AKP public key: %w", err)
	}

	key, err := mldsa.NewPublicKey(method.params, pub)
	if err != nil {
		return nil, fmt.Errorf("parse %s public key: %w", jwk.Alg, err)
	}

	return key, nil
}
