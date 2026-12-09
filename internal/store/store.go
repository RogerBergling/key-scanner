// Package store provides the SQLite persistence layer. Scan material and
// client metadata only ever leave this database through the authenticated
// admin listener.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database.
type Store struct {
	db   *sql.DB
	path string
}

// Open creates the database directory and file, applies pragmas, and migrates
// the schema.
func Open(path string) (*Store, error) {
	// #nosec G304 -- operator-controlled DB path, not request input.
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve DB_PATH: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}
	_ = os.Chmod(abs, 0o600)

	u := url.URL{Scheme: "file", Path: abs}
	u.RawQuery = strings.Join([]string{
		"_pragma=busy_timeout(5000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=secure_delete(1)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(1)",
		"_pragma=temp_store(MEMORY)",
		"_pragma=auto_vacuum(INCREMENTAL)",
		"_pragma=cache_size(-20000)",
		"_txlock=immediate",
	}, "&")

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db, path: abs}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the absolute database path.
func (s *Store) Path() string { return s.path }

func (s *Store) migrate(ctx context.Context) error {
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > 2 {
		return fmt.Errorf("database schema version %d is newer than this build supports", version)
	}
	if version == 2 {
		return nil
	}
	if version == 1 {
		return s.applyMigration(ctx, []string{
			`CREATE TABLE domain_exclusions (
				id TEXT PRIMARY KEY,
				pattern TEXT NOT NULL UNIQUE,
				note TEXT NOT NULL DEFAULT '',
				created_unix INTEGER NOT NULL
			)`,
			`PRAGMA user_version = 2`,
		})
	}

	stmts := []string{
		`CREATE TABLE requests (
			id TEXT PRIMARY KEY,
			created_at TEXT NOT NULL,
			created_unix INTEGER NOT NULL,
			kind TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			remote_addr TEXT NOT NULL DEFAULT '',
			remote_port TEXT NOT NULL DEFAULT '',
			client_tag TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT '',
			scheme TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			query TEXT NOT NULL DEFAULT '',
			proto TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			referer TEXT NOT NULL DEFAULT '',
			accept_language TEXT NOT NULL DEFAULT '',
			headers_json TEXT NOT NULL DEFAULT '[]',
			browser_json TEXT NOT NULL DEFAULT '{}',
			forwarded_for TEXT NOT NULL DEFAULT '',
			tls_json TEXT NOT NULL DEFAULT '{}',
			country TEXT NOT NULL DEFAULT '',
			asn TEXT NOT NULL DEFAULT '',
			scan_id TEXT NOT NULL DEFAULT '',
			status INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			bytes INTEGER NOT NULL DEFAULT 0,
			blocked INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_requests_created ON requests(created_unix DESC)`,
		`CREATE INDEX idx_requests_ip ON requests(client_ip, created_unix DESC)`,
		`CREATE INDEX idx_requests_scan ON requests(scan_id)`,
		`CREATE INDEX idx_requests_kind ON requests(kind, created_unix DESC)`,
		`CREATE TABLE scans (
			id TEXT PRIMARY KEY,
			created_at TEXT NOT NULL,
			created_unix INTEGER NOT NULL,
			kind TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			client_tag TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			grade TEXT NOT NULL DEFAULT '',
			score INTEGER NOT NULL DEFAULT 0,
			summary TEXT NOT NULL DEFAULT '',
			findings_json TEXT NOT NULL DEFAULT '[]',
			result_json TEXT NOT NULL DEFAULT '{}',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT '',
			starred INTEGER NOT NULL DEFAULT 0,
			note TEXT NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_scans_created ON scans(created_unix DESC)`,
		`CREATE INDEX idx_scans_kind ON scans(kind, created_unix DESC)`,
		`CREATE INDEX idx_scans_ip ON scans(client_ip, created_unix DESC)`,
		`CREATE INDEX idx_scans_target ON scans(target)`,
		`CREATE TABLE admin_sessions (
			token_hash TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			csrf TEXT NOT NULL,
			created_unix INTEGER NOT NULL,
			expires_unix INTEGER NOT NULL,
			client_ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_unix)`,
		`CREATE TABLE webauthn_challenges (
			token_hash TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			rp_id TEXT NOT NULL,
			data TEXT NOT NULL,
			expires_unix INTEGER NOT NULL
		)`,
		`CREATE TABLE passkeys (
			id TEXT PRIMARY KEY,
			rp_id TEXT NOT NULL,
			credential_json TEXT NOT NULL,
			credential_id TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL DEFAULT '',
			sign_count INTEGER NOT NULL DEFAULT 0,
			created_unix INTEGER NOT NULL,
			last_used_unix INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX idx_passkeys_rp ON passkeys(rp_id)`,
		`CREATE TABLE blocks (
			id TEXT PRIMARY KEY,
			cidr TEXT NOT NULL UNIQUE,
			note TEXT NOT NULL DEFAULT '',
			created_unix INTEGER NOT NULL
		)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			at TEXT NOT NULL,
			at_unix INTEGER NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_audit_at ON audit(at_unix DESC)`,
		`CREATE TABLE domain_exclusions (
			id TEXT PRIMARY KEY,
			pattern TEXT NOT NULL UNIQUE,
			note TEXT NOT NULL DEFAULT '',
			created_unix INTEGER NOT NULL
		)`,
		`PRAGMA user_version = 2`,
	}
	return s.applyMigration(ctx, stmts)
}

func (s *Store) applyMigration(ctx context.Context, stmts []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration: %w", err)
	}
	defer tx.Rollback()
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}
	return nil
}

// Vacuum checkpoints the WAL and rebuilds the database so deleted rows do not
// remain recoverable in free pages after a purge.
func (s *Store) Vacuum(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("checkpoint WAL: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("vacuum database: %w", err)
	}
	return nil
}

func (s *Store) InsertRequest(ctx context.Context, r *model.Request) error {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO requests (
		id, created_at, created_unix, kind, client_ip, remote_addr, remote_port, client_tag,
		method, scheme, host, path, query, proto, user_agent, referer, accept_language,
		headers_json, browser_json, forwarded_for, tls_json, country, asn, scan_id,
		status, duration_ms, bytes, blocked, error, note
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.CreatedAt.UTC().Format(time.RFC3339Nano), r.CreatedAt.Unix(), r.Kind,
		r.ClientIP, r.RemoteAddr, r.RemotePort, r.ClientTag, r.Method, r.Scheme, r.Host,
		r.Path, r.Query, r.Proto, r.UserAgent, r.Referer, r.AcceptLanguage,
		emptyJSON(r.HeadersJSON, "[]"), emptyJSON(r.BrowserJSON, "{}"), r.ForwardedFor,
		emptyJSON(r.TLSJSON, "{}"), r.Country, r.ASN, r.ScanID, r.Status, r.DurationMS,
		r.Bytes, boolInt(r.Blocked), r.Error, r.Note)
	if err != nil {
		return fmt.Errorf("insert request: %w", err)
	}
	return nil
}

func (s *Store) InsertScan(ctx context.Context, sc *model.Scan) error {
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scans (
		id, created_at, created_unix, kind, target, client_ip, client_tag, user_agent,
		status, grade, score, summary, findings_json, result_json, duration_ms, error,
		starred, note, tags
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sc.ID, sc.CreatedAt.UTC().Format(time.RFC3339Nano), sc.CreatedAt.Unix(), sc.Kind,
		sc.Target, sc.ClientIP, sc.ClientTag, sc.UserAgent, sc.Status, sc.Grade, sc.Score,
		sc.Summary, emptyJSON(sc.FindingsJSON, "[]"), emptyJSON(sc.ResultJSON, "{}"),
		sc.DurationMS, sc.Error, boolInt(sc.Starred), sc.Note, sc.Tags)
	if err != nil {
		return fmt.Errorf("insert scan: %w", err)
	}
	return nil
}

func (s *Store) GetScan(ctx context.Context, id string) (*model.Scan, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, created_at, created_unix, kind, target,
		client_ip, client_tag, user_agent, status, grade, score, summary, findings_json,
		result_json, duration_ms, error, starred, note, tags FROM scans WHERE id = ?`, id)
	return scanRow(row)
}

func (s *Store) DeleteScan(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateScanMeta(ctx context.Context, id string, starred bool, note, tags string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET starred=?, note=?, tags=? WHERE id=?`,
		boolInt(starred), note, tags, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) GetRequest(ctx context.Context, id string) (*model.Request, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, created_at, created_unix, kind, client_ip,
		remote_addr, remote_port, client_tag, method, scheme, host, path, query, proto,
		user_agent, referer, accept_language, headers_json, browser_json, forwarded_for,
		tls_json, country, asn, scan_id, status, duration_ms, bytes, blocked, error, note
		FROM requests WHERE id = ?`, id)
	return requestRow(row)
}

func (s *Store) DeleteRequest(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) Audit(ctx context.Context, actor, action, details, clientIP string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, at_unix, actor, action, details, client_ip)
		VALUES (?,?,?,?,?,?)`, now.Format(time.RFC3339), now.Unix(), actor, action, details, clientIP)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]model.Audit, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, actor, action, details, client_ip
		FROM audit ORDER BY at_unix DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Audit
	for rows.Next() {
		var a model.Audit
		var at string
		if err := rows.Scan(&a.ID, &at, &a.Actor, &a.Action, &a.Details, &a.ClientIP); err != nil {
			return nil, err
		}
		a.At, _ = time.Parse(time.RFC3339, at)
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanRow(row *sql.Row) (*model.Scan, error) {
	var sc model.Scan
	var created string
	var unix int64
	var starred int
	err := row.Scan(&sc.ID, &created, &unix, &sc.Kind, &sc.Target, &sc.ClientIP, &sc.ClientTag,
		&sc.UserAgent, &sc.Status, &sc.Grade, &sc.Score, &sc.Summary, &sc.FindingsJSON,
		&sc.ResultJSON, &sc.DurationMS, &sc.Error, &starred, &sc.Note, &sc.Tags)
	if err != nil {
		return nil, err
	}
	sc.CreatedAt = time.Unix(unix, 0).UTC()
	sc.Starred = starred != 0
	return &sc, nil
}

func scanRows(rows *sql.Rows) ([]model.Scan, error) {
	defer rows.Close()
	var out []model.Scan
	for rows.Next() {
		var sc model.Scan
		var created string
		var unix int64
		var starred int
		err := rows.Scan(&sc.ID, &created, &unix, &sc.Kind, &sc.Target, &sc.ClientIP, &sc.ClientTag,
			&sc.UserAgent, &sc.Status, &sc.Grade, &sc.Score, &sc.Summary, &sc.FindingsJSON,
			&sc.ResultJSON, &sc.DurationMS, &sc.Error, &starred, &sc.Note, &sc.Tags)
		if err != nil {
			return nil, err
		}
		sc.CreatedAt = time.Unix(unix, 0).UTC()
		sc.Starred = starred != 0
		out = append(out, sc)
	}
	return out, rows.Err()
}

func requestRow(row *sql.Row) (*model.Request, error) {
	var r model.Request
	var created string
	var unix int64
	var blocked int
	err := row.Scan(&r.ID, &created, &unix, &r.Kind, &r.ClientIP, &r.RemoteAddr,
		&r.RemotePort, &r.ClientTag, &r.Method, &r.Scheme, &r.Host, &r.Path, &r.Query,
		&r.Proto, &r.UserAgent, &r.Referer, &r.AcceptLanguage, &r.HeadersJSON,
		&r.BrowserJSON, &r.ForwardedFor, &r.TLSJSON, &r.Country, &r.ASN, &r.ScanID,
		&r.Status, &r.DurationMS, &r.Bytes, &blocked, &r.Error, &r.Note)
	if err != nil {
		return nil, err
	}
	r.CreatedAt = time.Unix(unix, 0).UTC()
	r.Blocked = blocked != 0
	return &r, nil
}

func requestRows(rows *sql.Rows) ([]model.Request, error) {
	defer rows.Close()
	var out []model.Request
	for rows.Next() {
		var r model.Request
		var created string
		var unix int64
		var blocked int
		err := rows.Scan(&r.ID, &created, &unix, &r.Kind, &r.ClientIP, &r.RemoteAddr,
			&r.RemotePort, &r.ClientTag, &r.Method, &r.Scheme, &r.Host, &r.Path, &r.Query,
			&r.Proto, &r.UserAgent, &r.Referer, &r.AcceptLanguage, &r.HeadersJSON,
			&r.BrowserJSON, &r.ForwardedFor, &r.TLSJSON, &r.Country, &r.ASN, &r.ScanID,
			&r.Status, &r.DurationMS, &r.Bytes, &blocked, &r.Error, &r.Note)
		if err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(unix, 0).UTC()
		r.Blocked = blocked != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func emptyJSON(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// IsNotFound reports whether an error is sql.ErrNoRows.
func IsNotFound(err error) bool { return errors.Is(err, sql.ErrNoRows) }
