//go:build go1.27

package dex

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbjwt "github.com/netbirdio/netbird/shared/auth/jwt"
)

// TestEmbeddedIdPSignsWithMLDSA runs the embedded Dex with an ML-DSA-65 signer and
// validates a token from it the way management does: with the key fetcher that reads
// Dex's keys from storage.
func TestEmbeddedIdPSignsWithMLDSA(t *testing.T) {
	const (
		issuer   = "http://localhost:5597/oauth2"
		clientID = "netbird-dashboard"
	)
	ctx := context.Background()

	cfg := &YAMLConfig{
		Issuer:           issuer,
		Storage:          Storage{Type: "sqlite3", Config: map[string]interface{}{"file": t.TempDir() + "/dex.db"}},
		Web:              Web{HTTP: "127.0.0.1:5597"},
		SigningAlgorithm: "ML-DSA-65",
		EnablePasswordDB: true,
	}

	provider, err := NewProviderFromYAML(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = provider.Stop(ctx) })

	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		provider.Handler().ServeHTTP(rec, req)
		return rec
	}

	discovery := serve(httptest.NewRequest(http.MethodGet, "/oauth2/.well-known/openid-configuration", nil))
	require.Equal(t, http.StatusOK, discovery.Code)
	var meta struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	require.NoError(t, json.Unmarshal(discovery.Body.Bytes(), &meta))
	assert.Equal(t, []string{"ML-DSA-65"}, meta.Algs, "discovery should advertise ML-DSA-65")

	keys := serve(httptest.NewRequest(http.MethodGet, "/oauth2/keys", nil))
	require.Equal(t, http.StatusOK, keys.Code)
	var published struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(keys.Body.Bytes(), &published))
	require.NotEmpty(t, published.Keys)
	assert.Equal(t, "AKP", published.Keys[0]["kty"], "JWKS should publish an AKP key")
	assert.Equal(t, "ML-DSA-65", published.Keys[0]["alg"])
	assert.NotContains(t, published.Keys[0], "priv", "JWKS must not carry the seed")

	// The embedded IdP does not offer the password grant, so sign through the same
	// local signer NetBird configures for Dex, on the provider's storage.
	localSigner, err := getSigner(ctx, provider.storage, cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": clientID, "sub": "pq-user",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	idToken, err := localSigner.Sign(ctx, claims)
	require.NoError(t, err)

	header, err := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[0])
	require.NoError(t, err)
	assert.Contains(t, string(header), `"alg":"ML-DSA-65"`)

	validator := nbjwt.NewValidatorWithKeyFetcher(issuer, []string{clientID}, provider.GetJWKS)
	parsed, err := validator.ValidateAndParse(ctx, idToken)
	require.NoError(t, err)
	assert.True(t, parsed.Valid)

	parts := strings.Split(idToken, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	sig[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	_, err = validator.ValidateAndParse(ctx, strings.Join(parts, "."))
	assert.ErrorContains(t, err, "signature is invalid", "a modified signature must not validate")
}
