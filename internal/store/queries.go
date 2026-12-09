package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

// ScanFilter narrows an admin scan list.
type ScanFilter struct {
	Kind     string
	Grade    string
	Query    string
	ClientIP string
	Since    time.Time
	Starred  bool
	Sort     string
	Limit    int
	Offset   int
}

// RequestFilter narrows an admin traffic list.
type RequestFilter struct {
	Kind     string
	Method   string
	Query    string
	ClientIP string
	Since    time.Time
	Blocked  bool
	Limit    int
	Offset   int
}

// ListScans returns scans and the total matching row count.
func (s *Store) ListScans(ctx context.Context, f ScanFilter) ([]model.Scan, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	where, args := []string{"1=1"}, []any{}
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	if f.Grade != "" {
		where = append(where, "grade = ?")
		args = append(args, f.Grade)
	}
	if f.ClientIP != "" {
		where = append(where, "client_ip = ?")
		args = append(args, f.ClientIP)
	}
	if !f.Since.IsZero() {
		where = append(where, "created_unix >= ?")
		args = append(args, f.Since.Unix())
	}
	if f.Starred {
		where = append(where, "starred = 1")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + escapeLike(q) + "%"
		where = append(where, `(target LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR client_ip LIKE ? ESCAPE '\' OR user_agent LIKE ? ESCAPE '\' OR note LIKE ? ESCAPE '\' OR tags LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like, like)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM scans WHERE "+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	order := "created_unix DESC"
	switch f.Sort {
	case "oldest":
		order = "created_unix ASC"
	case "grade":
		order = "grade ASC, created_unix DESC"
	case "target":
		order = "target ASC, created_unix DESC"
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, created_unix, kind, target,
		client_ip, client_tag, user_agent, status, grade, score, summary, findings_json,
		result_json, duration_ms, error, starred, note, tags FROM scans WHERE `+clause+
		` ORDER BY `+order+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	out, err := scanRows(rows)
	return out, total, err
}

// ListRequests returns traffic rows and the total matching row count.
func (s *Store) ListRequests(ctx context.Context, f RequestFilter) ([]model.Request, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	where, args := []string{"1=1"}, []any{}
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	if f.Method != "" {
		where = append(where, "method = ?")
		args = append(args, f.Method)
	}
	if f.ClientIP != "" {
		where = append(where, "client_ip = ?")
		args = append(args, f.ClientIP)
	}
	if !f.Since.IsZero() {
		where = append(where, "created_unix >= ?")
		args = append(args, f.Since.Unix())
	}
	if f.Blocked {
		where = append(where, "blocked = 1")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + escapeLike(q) + "%"
		where = append(where, `(path LIKE ? ESCAPE '\' OR query LIKE ? ESCAPE '\' OR client_ip LIKE ? ESCAPE '\' OR user_agent LIKE ? ESCAPE '\' OR referer LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like, like)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM requests WHERE "+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, created_unix, kind, client_ip,
		remote_addr, remote_port, client_tag, method, scheme, host, path, query, proto,
		user_agent, referer, accept_language, headers_json, browser_json, forwarded_for,
		tls_json, country, asn, scan_id, status, duration_ms, bytes, blocked, error, note
		FROM requests WHERE `+clause+` ORDER BY created_unix DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	out, err := requestRows(rows)
	return out, total, err
}

// ClientProfile aggregates traffic for one client IP.
type ClientProfile struct {
	ClientIP    string    `json:"client_ip"`
	Requests    int64     `json:"requests"`
	Scans       int64     `json:"scans"`
	Blocked     int64     `json:"blocked"`
	DistinctUAs int64     `json:"distinct_uas"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	UserAgent   string    `json:"user_agent"`
	ClientTag   string    `json:"client_tag"`
	Path        string    `json:"path"`
}

// ListClients returns client profiles ordered by recent activity.
func (s *Store) ListClients(ctx context.Context, query string, limit int) ([]ClientProfile, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where, args := "", []any{}
	if query = strings.TrimSpace(query); query != "" {
		where = " WHERE client_ip LIKE ?"
		args = append(args, "%"+escapeLike(query)+"%")
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT
		client_ip,
		COUNT(*) AS requests,
		(SELECT COUNT(*) FROM scans WHERE scans.client_ip = requests.client_ip) AS scans,
		SUM(blocked) AS blocked,
		COUNT(DISTINCT user_agent) AS distinct_uas,
		MIN(created_unix) AS first_seen,
		MAX(created_unix) AS last_seen,
		(SELECT user_agent FROM requests r2 WHERE r2.client_ip = requests.client_ip ORDER BY created_unix DESC LIMIT 1) AS last_ua,
		(SELECT client_tag FROM requests r2 WHERE r2.client_ip = requests.client_ip ORDER BY created_unix DESC LIMIT 1) AS last_tag,
		(SELECT path FROM requests r2 WHERE r2.client_ip = requests.client_ip ORDER BY created_unix DESC LIMIT 1) AS last_path
		FROM requests`+where+`
		GROUP BY client_ip ORDER BY last_seen DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientProfile
	for rows.Next() {
		var p ClientProfile
		var first, last int64
		var ua, tag, path sql.NullString
		if err := rows.Scan(&p.ClientIP, &p.Requests, &p.Scans, &p.Blocked, &p.DistinctUAs,
			&first, &last, &ua, &tag, &path); err != nil {
			return nil, err
		}
		p.FirstSeen = time.Unix(first, 0).UTC()
		p.LastSeen = time.Unix(last, 0).UTC()
		p.UserAgent = ua.String
		p.ClientTag = tag.String
		p.Path = path.String
		out = append(out, p)
	}
	return out, rows.Err()
}

// Stats returns dashboard counters and lists.
func (s *Store) Stats(ctx context.Context) (model.Stats, error) {
	var st model.Stats
	since := time.Now().Add(-24 * time.Hour).Unix()

	count := func(query string, args ...any) int64 {
		var n int64
		_ = s.db.QueryRowContext(ctx, query, args...).Scan(&n)
		return n
	}
	st.Scans24h = count(`SELECT COUNT(*) FROM scans WHERE created_unix >= ?`, since)
	st.TLS24h = count(`SELECT COUNT(*) FROM scans WHERE created_unix >= ? AND kind IN ('tls','tls-paste')`, since)
	st.SSH24h = count(`SELECT COUNT(*) FROM scans WHERE created_unix >= ? AND kind IN ('ssh-host','ssh-key')`, since)
	st.Cert24h = count(`SELECT COUNT(*) FROM scans WHERE created_unix >= ? AND kind IN ('cert','csr','convert')`, since)
	st.Requests24h = count(`SELECT COUNT(*) FROM requests WHERE created_unix >= ?`, since)
	st.Blocked24h = count(`SELECT COUNT(*) FROM requests WHERE created_unix >= ? AND blocked = 1`, since)
	st.TotalScans = count(`SELECT COUNT(*) FROM scans`)
	st.TotalReqs = count(`SELECT COUNT(*) FROM requests`)
	st.Passkeys = count(`SELECT COUNT(*) FROM passkeys`)
	st.Storage = s.DBBytes(ctx)

	targets, _ := s.topCounts(ctx, `SELECT target, COUNT(*) FROM scans WHERE created_unix >= ? AND target <> '' GROUP BY target ORDER BY COUNT(*) DESC LIMIT 6`, since)
	clients, _ := s.topCounts(ctx, `SELECT client_ip, COUNT(*) FROM requests WHERE created_unix >= ? AND client_ip <> '' GROUP BY client_ip ORDER BY COUNT(*) DESC LIMIT 6`, since)
	st.TopTargets = targets
	st.TopClients = clients

	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, created_unix, kind, target,
		client_ip, client_tag, user_agent, status, grade, score, summary, findings_json,
		result_json, duration_ms, error, starred, note, tags FROM scans
		ORDER BY created_unix DESC LIMIT 8`)
	if err == nil {
		st.RecentScans, _ = scanRows(rows)
	}

	// Hourly request counts for the last 24 hours, filled as old -> new.
	hourly := make(map[int64]int64)
	rows, err = s.db.QueryContext(ctx, `SELECT (created_unix / 3600) * 3600 AS bucket, COUNT(*)
		FROM requests WHERE created_unix >= ? GROUP BY bucket`, since)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var b, n int64
			if rows.Scan(&b, &n) == nil {
				hourly[b] = n
			}
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	for i := 23; i >= 0; i-- {
		b := now.Add(-time.Duration(i) * time.Hour).Unix()
		st.Hourly = append(st.Hourly, model.Count{
			Label: time.Unix(b, 0).UTC().Format("15:04"),
			Count: hourly[b],
		})
	}
	return st, nil
}

func (s *Store) topCounts(ctx context.Context, query string, since int64) ([]model.Count, error) {
	rows, err := s.db.QueryContext(ctx, query, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Count
	for rows.Next() {
		var c model.Count
		if err := rows.Scan(&c.Label, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DBBytes returns the SQLite page usage.
func (s *Store) DBBytes(ctx context.Context) int64 {
	var pages, size int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		return 0
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size); err != nil {
		return 0
	}
	return pages * size
}

// DeleteScansBefore removes scans older than cutoff.
func (s *Store) DeleteScansBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE created_unix < ?`, cutoff.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteRequestsBefore removes traffic rows older than cutoff.
func (s *Store) DeleteRequestsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE created_unix < ?`, cutoff.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteAll removes all scans and traffic rows, preserving passkeys and blocks.
func (s *Store) DeleteAll(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM requests`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scans`); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeOldest removes the oldest traffic and scans in chunks until the
// database is under target bytes or a safety floor is reached.
func (s *Store) PurgeOldest(ctx context.Context, target int64) (int64, error) {
	var removed int64
	for i := 0; i < 200 && s.DBBytes(ctx) > target; i++ {
		res, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY created_unix ASC LIMIT 500)`)
		if err != nil {
			return removed, err
		}
		n, _ := res.RowsAffected()
		removed += n
		res, err = s.db.ExecContext(ctx, `DELETE FROM scans WHERE id IN (SELECT id FROM scans ORDER BY created_unix ASC LIMIT 100)`)
		if err != nil {
			return removed, err
		}
		n, _ = res.RowsAffected()
		removed += n
		if n == 0 && removed == 0 {
			break
		}
	}
	if removed > 0 {
		if _, err := s.db.ExecContext(ctx, `PRAGMA incremental_vacuum`); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func escapeLike(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `%`, `\%`)
	v = strings.ReplaceAll(v, `_`, `\_`)
	return v
}

// Ensure model import is used even if future refactors remove direct usage.
var _ = model.Scan{}

// GetScans loads scans by ID, preserving the caller's order and skipping
// missing rows. The admin caps the number of IDs before calling this.
func (s *Store) GetScans(ctx context.Context, ids []string) ([]model.Scan, error) {
	out := make([]model.Scan, 0, len(ids))
	for _, id := range ids {
		sc, err := s.GetScan(ctx, id)
		if err != nil {
			if IsNotFound(err) {
				continue
			}
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, nil
}
