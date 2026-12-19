package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/sessionkey"
	proxyauth "github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/util/crypt"
)

func TestSqlStore_ReplaceLegacySessionKeys(t *testing.T) {
	ctx := context.Background()
	store, cleanup, err := NewTestStoreFromSQL(ctx, "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	store.SetFieldEncrypt(fieldEncrypt)

	current, err := sessionkey.GenerateKeyPair()
	require.NoError(t, err)
	const accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	for _, svc := range []*rpservice.Service{
		{ID: "legacy", Domain: "legacy.example.com", SessionPrivateKey: "an Ed25519 private key", SessionPublicKey: "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
		{ID: "current", Domain: "current.example.com", SessionPrivateKey: current.PrivateKey, SessionPublicKey: current.PublicKey},
		{ID: "keyless", Domain: "keyless.example.com"},
	} {
		svc.AccountID, svc.Name = accountID, svc.ID
		require.NoError(t, store.CreateService(ctx, svc))
	}

	get := func(id string) *rpservice.Service {
		svc, err := store.GetServiceByID(ctx, LockingStrengthNone, accountID, id)
		require.NoError(t, err)
		return svc
	}

	require.NoError(t, store.ReplaceLegacySessionKeys(ctx))
	replaced := get("legacy")

	// The new pair belongs together and the private key is stored encrypted.
	token, err := sessionkey.SignToken(replaced.SessionPrivateKey, "user", "", replaced.Domain, proxyauth.MethodOIDC, nil, nil, time.Hour)
	require.NoError(t, err)
	publicKey, err := proxyauth.ParseSessionPublicKey(replaced.SessionPublicKey)
	require.NoError(t, err)
	_, _, _, _, _, err = proxyauth.ValidateSessionJWT(token, replaced.Domain, publicKey)
	require.NoError(t, err)
	var stored string
	require.NoError(t, store.db.Table("services").Where("id = ?", "legacy").Pluck("session_private_key", &stored).Error)
	assert.NotEqual(t, replaced.SessionPrivateKey, stored)

	assert.Equal(t, current.PublicKey, get("current").SessionPublicKey)
	assert.Equal(t, current.PrivateKey, get("current").SessionPrivateKey)
	assert.Empty(t, get("keyless").SessionPublicKey)

	// A second start changes nothing.
	require.NoError(t, store.ReplaceLegacySessionKeys(ctx))
	assert.Equal(t, replaced.SessionPublicKey, get("legacy").SessionPublicKey)
}
