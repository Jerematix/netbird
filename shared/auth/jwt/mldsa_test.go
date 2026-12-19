package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func akpJWK(kid, alg string, pub *mldsa.PublicKey) JSONWebKey {
	return JSONWebKey{
		Kty: akpKeyType,
		Kid: kid,
		Use: "sig",
		Alg: alg,
		Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
	}
}

func rsaJWK(kid string, pub *rsa.PublicKey) JSONWebKey {
	return JSONWebKey{
		Kty: "RSA",
		Kid: kid,
		Use: "sig",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func generateMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

// TestSigningMethodMLDSA_RFC9964Vector checks interoperability with the ML-DSA-65
// example of RFC 9964, Appendix A.1 (Figure 4): the JWK is derived from an all-zero
// seed, and its JWS must verify.
func TestSigningMethodMLDSA_RFC9964Vector(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-ml-dsa-65.json")
	require.NoError(t, err)

	var vector struct {
		JWK JSONWebKey `json:"jwk"`
		JWS string     `json:"jws"`
	}
	require.NoError(t, json.Unmarshal(raw, &vector))

	seedKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	require.NoError(t, err)

	pub, err := getPublicKeyFromAKP(vector.JWK, "ML-DSA-65")
	require.NoError(t, err)
	assert.True(t, seedKey.PublicKey().Equal(pub), "RFC public key should match the all-zero seed")

	dot := strings.LastIndex(vector.JWS, ".")
	require.Positive(t, dot)
	sig, err := base64.RawURLEncoding.DecodeString(vector.JWS[dot+1:])
	require.NoError(t, err)

	method := jwt.GetSigningMethod("ML-DSA-65")
	require.NotNil(t, method, "ML-DSA-65 should be registered with golang-jwt")
	assert.NoError(t, method.Verify(vector.JWS[:dot], sig, pub))

	sig[0] ^= 0x01
	assert.ErrorIs(t, method.Verify(vector.JWS[:dot], sig, pub), jwt.ErrSignatureInvalid)
}

func TestSigningMethodMLDSA_RoundTrip(t *testing.T) {
	for alg, method := range mldsaSigningMethods {
		t.Run(alg, func(t *testing.T) {
			key := generateMLDSAKey(t, method.params)

			sig, err := method.Sign("header.payload", key)
			require.NoError(t, err)
			assert.Len(t, sig, method.params.SignatureSize(), "signature size")
			assert.NoError(t, method.Verify("header.payload", sig, key.PublicKey()))
			assert.ErrorIs(t, method.Verify("header.payload2", sig, key.PublicKey()), jwt.ErrSignatureInvalid)
		})
	}

	key44 := generateMLDSAKey(t, mldsa.MLDSA44())
	method65 := mldsaSigningMethods["ML-DSA-65"]

	_, err := method65.Sign("header.payload", key44)
	assert.ErrorIs(t, err, jwt.ErrInvalidKey, "signing with a key of another parameter set")

	sig44, err := mldsaSigningMethods["ML-DSA-44"].Sign("header.payload", key44)
	require.NoError(t, err)
	assert.ErrorIs(t, method65.Verify("header.payload", sig44, key44.PublicKey()), jwt.ErrInvalidKey,
		"verifying with a key of another parameter set")

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	assert.ErrorIs(t, method65.Verify("header.payload", sig44, &rsaKey.PublicKey), jwt.ErrInvalidKeyType)
	assert.ErrorIs(t, method65.Verify("header.payload", sig44, (*mldsa.PublicKey)(nil)), jwt.ErrInvalidKeyType)
}

func TestGetPublicKeyFromAKP_Invalid(t *testing.T) {
	key65 := generateMLDSAKey(t, mldsa.MLDSA65())
	key44 := generateMLDSAKey(t, mldsa.MLDSA44())
	valid := akpJWK("kid", "ML-DSA-65", key65.PublicKey())

	padded := valid
	padded.Pub += "="

	wrongLength := valid
	wrongLength.Pub = base64.RawURLEncoding.EncodeToString(key44.PublicKey().Bytes())

	tests := []struct {
		name        string
		jwk         JSONWebKey
		tokenAlg    string
		errContains string
	}{
		{name: "missing alg", jwk: JSONWebKey{Kty: akpKeyType, Pub: valid.Pub}, tokenAlg: "ML-DSA-65", errContains: errAKPAlgMismatch.Error()},
		{name: "alg differs from token", jwk: valid, tokenAlg: "ML-DSA-44", errContains: errAKPAlgMismatch.Error()},
		{name: "unsupported alg", jwk: JSONWebKey{Kty: akpKeyType, Alg: "SLH-DSA", Pub: valid.Pub}, tokenAlg: "SLH-DSA", errContains: "unsupported AKP algorithm"},
		{name: "missing pub", jwk: JSONWebKey{Kty: akpKeyType, Alg: "ML-DSA-65"}, tokenAlg: "ML-DSA-65", errContains: "parse ML-DSA-65 public key"},
		{name: "padded pub", jwk: padded, tokenAlg: "ML-DSA-65", errContains: "decode AKP public key"},
		{name: "pub of another parameter set", jwk: wrongLength, tokenAlg: "ML-DSA-65", errContains: "parse ML-DSA-65 public key"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := getPublicKeyFromAKP(tc.jwk, tc.tokenAlg)
			require.Error(t, err)
			assert.Nil(t, key)
			assert.ErrorContains(t, err, tc.errContains)
		})
	}
}

// TestValidateAndParse_MLDSA verifies ML-DSA-65 tokens end to end against a JWKS
// that also holds an RSA key and a key type the validator does not know.
func TestValidateAndParse_MLDSA(t *testing.T) {
	const (
		pqKid      = "ml-dsa-65-kid"
		rsaKid     = "rs256-kid"
		unknownKid = "unknown-kid"
		issuer     = "https://issuer.example.com/"
		audience   = "netbird"
	)

	pqKey := generateMLDSAKey(t, mldsa.MLDSA65())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keys, err := json.Marshal([]JSONWebKey{
		rsaJWK(rsaKid, &rsaKey.PublicKey),
		akpJWK(pqKid, "ML-DSA-65", pqKey.PublicKey()),
	})
	require.NoError(t, err)
	unknown := `{"kty":"FUTURE","kid":"` + unknownKid + `","alg":"FUTURE-ALG","pub":"AAAA","params":{"x":1}}`
	jwks := []byte(`{"keys":[` + unknown + `,` + string(keys[1:len(keys)-1]) + `]}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	defer srv.Close()

	v := NewValidator(issuer, []string{audience}, srv.URL, false)

	claims := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": issuer,
			"aud": audience,
			"sub": "user-1",
			"iat": time.Now().Add(-time.Minute).Unix(),
			"exp": time.Now().Add(time.Hour).Unix(),
		}
	}
	sign := func(method jwt.SigningMethod, kid string, key interface{}) string {
		token := jwt.NewWithClaims(method, claims())
		token.Header["kid"] = kid
		signed, err := token.SignedString(key)
		require.NoError(t, err)
		return signed
	}
	ml65 := jwt.GetSigningMethod("ML-DSA-65")
	ml44 := jwt.GetSigningMethod("ML-DSA-44")
	require.NotNil(t, ml65)
	require.NotNil(t, ml44)

	t.Run("valid ML-DSA-65 token", func(t *testing.T) {
		parsed, err := v.ValidateAndParse(context.Background(), sign(ml65, pqKid, pqKey))
		require.NoError(t, err)
		require.True(t, parsed.Valid)
		assert.Equal(t, "user-1", parsed.Claims.(jwt.MapClaims)["sub"])
	})

	// The unknown key type next to the RSA key must not break RSA validation.
	t.Run("RS256 token from the same JWKS", func(t *testing.T) {
		_, err := v.ValidateAndParse(context.Background(), sign(jwt.SigningMethodRS256, rsaKid, rsaKey))
		assert.NoError(t, err)
	})

	const (
		badSignature = "signature is invalid"
		noKey        = "unable to find appropriate key"
	)
	rejected := []struct {
		name    string
		token   func() string
		wantErr string
	}{
		{name: "tampered payload", wantErr: badSignature, token: func() string {
			parts := strings.Split(sign(ml65, pqKid, pqKey), ".")
			forged := claims()
			forged["sub"] = "admin"
			payload, err := json.Marshal(forged)
			require.NoError(t, err)
			parts[1] = base64.RawURLEncoding.EncodeToString(payload)
			return strings.Join(parts, ".")
		}},
		{name: "signed by another ML-DSA-65 key", wantErr: badSignature, token: func() string {
			return sign(ml65, pqKid, generateMLDSAKey(t, mldsa.MLDSA65()))
		}},
		{name: "non-empty ML-DSA context", wantErr: badSignature, token: func() string {
			token := jwt.NewWithClaims(ml65, claims())
			token.Header["kid"] = pqKid
			input, err := token.SigningString()
			require.NoError(t, err)
			sig, err := pqKey.Sign(nil, []byte(input), &mldsa.Options{Context: "netbird"})
			require.NoError(t, err)
			return input + "." + base64.RawURLEncoding.EncodeToString(sig)
		}},
		{name: "RS256 header with the ML-DSA kid", wantErr: noKey, token: func() string {
			return sign(jwt.SigningMethodRS256, pqKid, rsaKey)
		}},
		{name: "ML-DSA-44 header with the ML-DSA-65 kid", wantErr: noKey, token: func() string {
			return sign(ml44, pqKid, generateMLDSAKey(t, mldsa.MLDSA44()))
		}},
		{name: "ML-DSA-65 header with the RSA kid", wantErr: "key is of invalid type", token: func() string {
			return sign(ml65, rsaKid, generateMLDSAKey(t, mldsa.MLDSA65()))
		}},
		{name: "HS256 keyed with the public ML-DSA key", wantErr: "signing method HS256 is invalid", token: func() string {
			return sign(jwt.SigningMethodHS256, pqKid, pqKey.PublicKey().Bytes())
		}},
		{name: "alg none", wantErr: "signing method none is invalid", token: func() string {
			return sign(jwt.SigningMethodNone, pqKid, jwt.UnsafeAllowNoneSignatureType)
		}},
		{name: "kid of the unknown key type", wantErr: noKey, token: func() string {
			return sign(ml65, unknownKid, pqKey)
		}},
		{name: "missing kid", wantErr: noKey, token: func() string {
			signed, err := jwt.NewWithClaims(ml65, claims()).SignedString(pqKey)
			require.NoError(t, err)
			return signed
		}},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := v.ValidateAndParse(context.Background(), tc.token())
			assert.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, parsed)
		})
	}
}
