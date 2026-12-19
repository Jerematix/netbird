package store

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/sessionkey"
	proxyauth "github.com/netbirdio/netbird/proxy/auth"
)

// ReplaceLegacySessionKeys gives every reverse proxy service and agent network provider that
// still has an Ed25519 session key pair a new ML-DSA-65 one. Sessions signed with the old key
// end: users sign in again. Call it after SetFieldEncrypt, the new private keys are stored
// encrypted like the old ones.
func (s *SqlStore) ReplaceLegacySessionKeys(ctx context.Context) error {
	return s.transaction(ctx, func(tx *gorm.DB) error {
		for _, table := range []string{"services", "agent_network_providers"} {
			var rows []struct {
				ID               string
				SessionPublicKey string
			}
			if err := tx.Table(table).Select("id", "session_public_key").Where("session_public_key <> ''").Find(&rows).Error; err != nil {
				return fmt.Errorf("read session keys of %s: %w", table, err)
			}

			replaced := 0
			for _, row := range rows {
				if _, err := proxyauth.ParseSessionPublicKey(row.SessionPublicKey); err == nil {
					continue
				}
				pair, err := sessionkey.GenerateKeyPair()
				if err != nil {
					return err
				}
				if s.fieldEncrypt != nil {
					if pair.PrivateKey, err = s.fieldEncrypt.Encrypt(pair.PrivateKey); err != nil {
						return fmt.Errorf("encrypt session key: %w", err)
					}
				}
				if err := tx.Table(table).Where("id = ?", row.ID).Updates(map[string]any{
					"session_private_key": pair.PrivateKey,
					"session_public_key":  pair.PublicKey,
				}).Error; err != nil {
					return fmt.Errorf("replace session key in %s: %w", table, err)
				}
				replaced++
			}
			if replaced > 0 {
				log.WithContext(ctx).Infof("replaced %d legacy session keys in %s with ML-DSA-65 keys", replaced, table)
			}
		}
		return nil
	})
}
