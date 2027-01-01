package storage

import (
	"database/sql"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// A database created by v1.0.0 (schema v2) must upgrade in place to v3 with
// its data intact and last_status_code defaulting to "never observed" (0).
func TestMigrationV3UpgradesV1Database(t *testing.T) {
	if len(migrations) < 3 {
		t.Fatalf("expected at least 3 migrations, have %d", len(migrations))
	}
	path := t.TempDir() + "/v1.db"
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // exactly what v1.0.0 applied
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
		raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, 'x')`, i+1)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	raw.Exec(`INSERT INTO projects(name, created_at, updated_at) VALUES('legacy', ?, ?)`, now, now)
	if _, err := raw.Exec(`INSERT INTO endpoints(project_id, host, scheme, method, path, created_at, updated_at) VALUES(1,'legacy.test','http','GET','/old',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	defer s.Close()
	eps, err := s.ListEndpoints(1)
	if err != nil || len(eps) != 1 || eps[0].Path != "/old" || eps[0].Host != "legacy.test" {
		t.Fatalf("legacy data lost: %v %+v", err, eps)
	}
	if eps[0].LastStatusCode != 0 {
		t.Errorf("legacy last_status_code = %d, want 0", eps[0].LastStatusCode)
	}
	var v int
	s.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v)
	if v != len(migrations) {
		t.Errorf("schema version %d, want %d", v, len(migrations))
	}

	// status code persists; a later probe that observed nothing (0) must not erase it
	if err := s.UpdateEndpointStatus(eps[0].ID, "tested", 10, time.Now().UTC(), types.AuthNone, 404); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateEndpointStatus(eps[0].ID, "error", 10, time.Now().UTC(), types.AuthNone, 0); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetEndpoint(eps[0].ID)
	if got.LastStatusCode != 404 || got.Status != "error" {
		t.Errorf("after updates: code=%d status=%s", got.LastStatusCode, got.Status)
	}
	st, err := s.DashboardStats()
	if err != nil || st.HTTPStatusDist["4xx"] != 1 {
		t.Errorf("http_status_dist = %v (%v)", st.HTTPStatusDist, err)
	}
}
