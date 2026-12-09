package store

import (
	"bytes"
	"context"
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestRequestsAndScans(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	req := &model.Request{
		ID: "req_test", Kind: "page", ClientIP: "203.0.113.9", Method: "GET",
		Path: "/", Status: 200, HeadersJSON: "[]", BrowserJSON: "{}", TLSJSON: "{}",
	}
	if err := st.InsertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetRequest(ctx, req.ID)
	if err != nil || got.ClientIP != "203.0.113.9" {
		t.Fatalf("get request: %+v %v", got, err)
	}
	reqs, total, err := st.ListRequests(ctx, RequestFilter{Query: "203.0.113"})
	if err != nil || total != 1 || len(reqs) != 1 {
		t.Fatalf("list requests: %d %v %v", total, reqs, err)
	}

	scan := &model.Scan{
		ID: "scan_test", Kind: "tls", Target: "example.com", ClientIP: "203.0.113.9",
		Status: "ok", Grade: "A", Score: 95, Summary: "ok",
		FindingsJSON: "[]", ResultJSON: `{"target":"example.com"}`,
	}
	if err := st.InsertScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	scans, total, err := st.ListScans(ctx, ScanFilter{Kind: "tls"})
	if err != nil || total != 1 || len(scans) != 1 {
		t.Fatalf("list scans: %d %v %v", total, scans, err)
	}
	if err := st.UpdateScanMeta(ctx, scan.ID, true, "note", "tag1,tag2"); err != nil {
		t.Fatal(err)
	}
	gotScan, err := st.GetScan(ctx, scan.ID)
	if err != nil || !gotScan.Starred || gotScan.Note != "note" {
		t.Fatalf("scan meta: %+v %v", gotScan, err)
	}
	if err := st.DeleteScan(ctx, scan.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetScan(ctx, scan.ID); !IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}

	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalReqs != 1 || stats.TotalScans != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if st.DBBytes(ctx) <= 0 {
		t.Fatal("expected non-zero database size")
	}
}

func TestBlocksSessionsPasskeysAudit(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if err := st.AddBlock(ctx, "blk_1", "203.0.113.0/24", "test"); err != nil {
		t.Fatal(err)
	}
	addr, _ := netip.ParseAddr("203.0.113.9")
	blocked, note, err := st.Blocked(ctx, addr)
	if err != nil || !blocked || note != "test" {
		t.Fatalf("blocked: %v %q %v", blocked, note, err)
	}
	other, _ := netip.ParseAddr("198.51.100.1")
	if blocked, _, _ := st.Blocked(ctx, other); blocked {
		t.Fatal("different IP should not be blocked")
	}
	blocks, _ := st.ListBlocks(ctx)
	if len(blocks) != 1 {
		t.Fatal("expected one block")
	}
	if err := st.DeleteBlock(ctx, "blk_1"); err != nil {
		t.Fatal(err)
	}

	if err := st.CreateAdminSession(ctx, "hash", "admin", "csrf", "127.0.0.1", "ua", time.Hour); err != nil {
		t.Fatal(err)
	}
	sess, err := st.GetAdminSession(ctx, "hash")
	if err != nil || sess.CSRF != "csrf" {
		t.Fatalf("session: %+v %v", sess, err)
	}
	if err := st.DeleteAdminSession(ctx, "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAdminSession(ctx, "hash"); !IsNotFound(err) {
		t.Fatalf("expected session gone, got %v", err)
	}

	if err := st.PutChallenge(ctx, "ch", "login", "example.com", "{}", time.Minute); err != nil {
		t.Fatal(err)
	}
	kind, rp, _, err := st.TakeChallenge(ctx, "ch")
	if err != nil || kind != "login" || rp != "example.com" {
		t.Fatalf("challenge: %s %s %v", kind, rp, err)
	}
	if _, _, _, err := st.TakeChallenge(ctx, "ch"); err == nil {
		t.Fatal("challenge should be one-time")
	}

	pk := &model.Passkey{ID: "pk_1", RPID: "admin.example.com", CredentialJSON: "{}", CredentialID: "cred", Name: "laptop", CreatedAt: time.Now()}
	if err := st.AddPasskey(ctx, pk); err != nil {
		t.Fatal(err)
	}
	passkeys, err := st.ListPasskeysForRP(ctx, "admin.example.com")
	if err != nil || len(passkeys) != 1 {
		t.Fatalf("passkeys: %v %v", passkeys, err)
	}
	if n, _ := st.CountPasskeysForRP(ctx, "admin.example.com"); n != 1 {
		t.Fatalf("count: %d", n)
	}
	if err := st.UpdatePasskeyUsed(ctx, "cred", 3); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePasskey(ctx, "pk_1"); err != nil {
		t.Fatal(err)
	}

	if err := st.Audit(ctx, "admin", "test", "detail", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	audit, err := st.ListAudit(ctx, 10)
	if err != nil || len(audit) != 1 || audit[0].Action != "test" {
		t.Fatalf("audit: %v %v", audit, err)
	}
}

func TestRetention(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)
	if err := st.InsertRequest(ctx, &model.Request{ID: "old", CreatedAt: old, ClientIP: "1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertRequest(ctx, &model.Request{ID: "new", CreatedAt: time.Now(), ClientIP: "1.2.3.5"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertScan(ctx, &model.Scan{ID: "oldscan", CreatedAt: old, Kind: "tls", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	n, err := st.DeleteRequestsBefore(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("delete requests: %d %v", n, err)
	}
	n, err = st.DeleteScansBefore(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("delete scans: %d %v", n, err)
	}
	if err := st.DeleteAll(ctx); err != nil {
		t.Fatal(err)
	}
	if stats, _ := st.Stats(ctx); stats.TotalReqs != 0 || stats.TotalScans != 0 {
		t.Fatalf("expected empty stats: %+v", stats)
	}
}

func TestPurgeRemovesRecoverableContent(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	marker := "PURGE-MARKER-d9f2c1c4"
	if err := st.InsertRequest(ctx, &model.Request{ID: "req_purge", Note: marker, ClientIP: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertScan(ctx, &model.Scan{ID: "scan_purge", Kind: "tls", Target: marker, ResultJSON: `{"marker":"` + marker + `"}`}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAll(ctx); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(st.Path())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(marker)) {
		t.Fatal("purged marker is still recoverable from the database file")
	}
}

func TestDomainExclusions(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.AddDomainExclusion(ctx, "dom_1", "Example.COM", "internal namespace"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddDomainExclusion(ctx, "dom_2", "*.wild.example", "wildcard"); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListDomainExclusions(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list exclusions: %+v %v", list, err)
	}
	for _, host := range []string{"example.com", "kali.example.com", "deep.kali.example.com"} {
		excluded, err := st.DomainExcluded(ctx, host)
		if err != nil || !excluded {
			t.Errorf("expected %s excluded: %v %v", host, excluded, err)
		}
	}
	for _, host := range []string{"notexample.com", "example.com.evil", "example.org"} {
		excluded, err := st.DomainExcluded(ctx, host)
		if err != nil || excluded {
			t.Errorf("expected %s not excluded: %v %v", host, excluded, err)
		}
	}
	if excluded, _ := st.DomainExcluded(ctx, "wild.example"); excluded {
		t.Error("wildcard pattern should not match the apex")
	}
	if excluded, _ := st.DomainExcluded(ctx, "a.wild.example"); !excluded {
		t.Error("wildcard pattern should match a subdomain")
	}
	if err := st.AddDomainExclusion(ctx, "dom_bad", "192.168.10.11", "not a domain"); err == nil {
		t.Fatal("IP pattern should be rejected")
	}
	if err := st.DeleteDomainExclusion(ctx, "dom_1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteDomainExclusion(ctx, "dom_1"); !IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestMigrationFromVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("migrate v1: %v", err)
	}
	defer st.Close()
	var version int
	if err := st.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Fatalf("expected schema version 2, got %d", version)
	}
	if _, err := st.ListDomainExclusions(context.Background()); err != nil {
		t.Fatalf("domain table missing after migration: %v", err)
	}
}
