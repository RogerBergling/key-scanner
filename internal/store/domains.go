package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/RogerBergling/key-scanner/internal/domainfilter"
	"github.com/RogerBergling/key-scanner/internal/model"
)

// ListDomainExclusions returns admin-managed domain patterns, newest first.
func (s *Store) ListDomainExclusions(ctx context.Context) ([]model.DomainExclusion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, pattern, note, created_unix
		FROM domain_exclusions ORDER BY created_unix DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DomainExclusion
	for rows.Next() {
		var d model.DomainExclusion
		var created int64
		if err := rows.Scan(&d.ID, &d.Pattern, &d.Note, &created); err != nil {
			return nil, err
		}
		d.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}

// AddDomainExclusion stores a normalized domain pattern.
func (s *Store) AddDomainExclusion(ctx context.Context, id, pattern, note string) error {
	normalized, err := domainfilter.NormalizePattern(pattern)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO domain_exclusions
		(id, pattern, note, created_unix) VALUES (?,?,?,?)`,
		id, normalized, note, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("add domain exclusion (duplicate pattern?): %w", err)
	}
	return nil
}

// DeleteDomainExclusion removes one pattern.
func (s *Store) DeleteDomainExclusion(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM domain_exclusions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DomainExcluded reports whether host matches any admin-managed pattern.
// The host is normalized again so callers cannot bypass the filter with
// case/trailing-dot variants.
func (s *Store) DomainExcluded(ctx context.Context, host string) (bool, error) {
	normalized, err := domainfilter.NormalizeHost(host)
	if err != nil {
		return false, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT pattern FROM domain_exclusions`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var pattern string
		if err := rows.Scan(&pattern); err != nil {
			return false, err
		}
		if domainfilter.Matches(pattern, normalized) {
			return true, nil
		}
	}
	return false, rows.Err()
}
