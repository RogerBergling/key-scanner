package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

// AdminSession is a server-side admin login session. Only the SHA-256 hash of
// the cookie token is stored.
type AdminSession struct {
	TokenHash string
	Username  string
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
	ClientIP  string
	UserAgent string
}

// CreateAdminSession stores a new session.
func (s *Store) CreateAdminSession(ctx context.Context, tokenHash, username, csrf, clientIP, ua string, ttl time.Duration) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions
		(token_hash, username, csrf, created_unix, expires_unix, client_ip, user_agent)
		VALUES (?,?,?,?,?,?,?)`, tokenHash, username, csrf, now.Unix(), now.Add(ttl).Unix(), clientIP, ua)
	return err
}

// GetAdminSession returns a live session by token hash.
func (s *Store) GetAdminSession(ctx context.Context, tokenHash string) (*AdminSession, error) {
	row := s.db.QueryRowContext(ctx, `SELECT token_hash, username, csrf, created_unix, expires_unix,
		client_ip, user_agent FROM admin_sessions WHERE token_hash = ? AND expires_unix > ?`,
		tokenHash, time.Now().Unix())
	var a AdminSession
	var created, expires int64
	if err := row.Scan(&a.TokenHash, &a.Username, &a.CSRF, &created, &expires, &a.ClientIP, &a.UserAgent); err != nil {
		return nil, err
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	a.ExpiresAt = time.Unix(expires, 0).UTC()
	return &a, nil
}

// DeleteAdminSession removes one session.
func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// PurgeExpiredSessions removes expired sessions and challenges.
func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_unix <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE expires_unix <= ?`, now)
	return err
}

// PutChallenge stores a one-time WebAuthn ceremony session.
func (s *Store) PutChallenge(ctx context.Context, tokenHash, kind, rpID, data string, ttl time.Duration) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO webauthn_challenges
		(token_hash, kind, rp_id, data, expires_unix) VALUES (?,?,?,?,?)`,
		tokenHash, kind, rpID, data, now.Add(ttl).Unix())
	return err
}

// TakeChallenge loads and deletes a one-time challenge.
func (s *Store) TakeChallenge(ctx context.Context, tokenHash string) (kind, rpID, data string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", "", err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT kind, rp_id, data FROM webauthn_challenges
		WHERE token_hash = ? AND expires_unix > ?`, tokenHash, time.Now().Unix()).Scan(&kind, &rpID, &data)
	if err != nil {
		return "", "", "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE token_hash = ?`, tokenHash); err != nil {
		return "", "", "", err
	}
	return kind, rpID, data, tx.Commit()
}

// AddPasskey stores a new credential.
func (s *Store) AddPasskey(ctx context.Context, p *model.Passkey) error {
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO passkeys
		(id, rp_id, credential_json, credential_id, name, sign_count, created_unix, last_used_unix)
		VALUES (?,?,?,?,?,?,?,?)`, p.ID, p.RPID, p.CredentialJSON, p.CredentialID, p.Name,
		p.SignCount, p.CreatedAt.Unix(), unixOrZero(p.LastUsedAt))
	return err
}

// ListPasskeys returns credentials for all RP IDs.
func (s *Store) ListPasskeys(ctx context.Context) ([]model.Passkey, error) {
	return s.listPasskeys(ctx, `SELECT id, rp_id, credential_json, credential_id, name, sign_count,
		created_unix, last_used_unix FROM passkeys ORDER BY created_unix DESC`)
}

// ListPasskeysForRP returns credentials bound to one RP ID.
func (s *Store) ListPasskeysForRP(ctx context.Context, rpID string) ([]model.Passkey, error) {
	return s.listPasskeys(ctx, `SELECT id, rp_id, credential_json, credential_id, name, sign_count,
		created_unix, last_used_unix FROM passkeys WHERE rp_id = ? ORDER BY created_unix DESC`, rpID)
}

func (s *Store) listPasskeys(ctx context.Context, query string, args ...any) ([]model.Passkey, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Passkey
	for rows.Next() {
		var p model.Passkey
		var created, lastUsed int64
		if err := rows.Scan(&p.ID, &p.RPID, &p.CredentialJSON, &p.CredentialID, &p.Name,
			&p.SignCount, &created, &lastUsed); err != nil {
			return nil, err
		}
		p.CreatedAt = time.Unix(created, 0).UTC()
		if lastUsed > 0 {
			p.LastUsedAt = time.Unix(lastUsed, 0).UTC()
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPasskeyByCredentialID returns one credential.
func (s *Store) GetPasskeyByCredentialID(ctx context.Context, credentialID string) (*model.Passkey, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, rp_id, credential_json, credential_id, name,
		sign_count, created_unix, last_used_unix FROM passkeys WHERE credential_id = ?`, credentialID)
	var p model.Passkey
	var created, lastUsed int64
	if err := row.Scan(&p.ID, &p.RPID, &p.CredentialJSON, &p.CredentialID, &p.Name,
		&p.SignCount, &created, &lastUsed); err != nil {
		return nil, err
	}
	p.CreatedAt = time.Unix(created, 0).UTC()
	if lastUsed > 0 {
		p.LastUsedAt = time.Unix(lastUsed, 0).UTC()
	}
	return &p, nil
}

// DeletePasskey removes one credential.
func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdatePasskeyUsed records a successful assertion.
func (s *Store) UpdatePasskeyUsed(ctx context.Context, credentialID string, signCount uint32) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passkeys SET sign_count = ?, last_used_unix = ?
		WHERE credential_id = ?`, signCount, time.Now().Unix(), credentialID)
	return err
}

// CountPasskeysForRP returns how many credentials exist for an RP ID.
func (s *Store) CountPasskeysForRP(ctx context.Context, rpID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE rp_id = ?`, rpID).Scan(&n)
	return n, err
}

// ListBlocks returns all admin blocklist entries.
func (s *Store) ListBlocks(ctx context.Context) ([]model.Block, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cidr, note, created_unix FROM blocks ORDER BY created_unix DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Block
	for rows.Next() {
		var b model.Block
		var created int64
		if err := rows.Scan(&b.ID, &b.CIDR, &b.Note, &created); err != nil {
			return nil, err
		}
		b.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}

// AddBlock inserts an IP or CIDR.
func (s *Store) AddBlock(ctx context.Context, id, cidr, note string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO blocks (id, cidr, note, created_unix) VALUES (?,?,?,?)`,
		id, cidr, note, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("add block (duplicate CIDR?): %w", err)
	}
	return nil
}

// DeleteBlock removes an entry.
func (s *Store) DeleteBlock(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM blocks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// Blocked reports whether addr matches a stored block and returns the note.
func (s *Store) Blocked(ctx context.Context, addr netip.Addr) (bool, string, error) {
	if !addr.IsValid() {
		return false, "", nil
	}
	blocks, err := s.ListBlocks(ctx)
	if err != nil {
		return false, "", err
	}
	for _, b := range blocks {
		p, err := netip.ParsePrefix(b.CIDR)
		if err != nil {
			continue
		}
		if p.Contains(addr) {
			return true, b.Note, nil
		}
	}
	return false, "", nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
