// Package storage implements local SQLite persistence for API Fortress.
package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

// Open opens (and if needed migrates) the database at path.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// modernc sqlite is safest with a single writer connection.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

var migrations = []string{
	// v1 initial schema
	`CREATE TABLE IF NOT EXISTS projects (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE COLLATE NOCASE,
		description TEXT NOT NULL DEFAULT '',
		environment TEXT NOT NULL DEFAULT 'development',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS targets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
		host TEXT NOT NULL,
		base_url TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		UNIQUE(project_id, host)
	);
	CREATE TABLE IF NOT EXISTS endpoints (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
		host TEXT NOT NULL,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		group_name TEXT NOT NULL DEFAULT '',
		auth_type TEXT NOT NULL DEFAULT 'unknown',
		status TEXT NOT NULL DEFAULT 'pending',
		last_tested TEXT,
		risk_score INTEGER NOT NULL DEFAULT 0,
		schema_json TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT 'manual',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		UNIQUE(project_id, host, method, path)
	);
	CREATE INDEX IF NOT EXISTS idx_endpoints_project ON endpoints(project_id);
	CREATE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host);
	CREATE INDEX IF NOT EXISTS idx_endpoints_status ON endpoints(status);
	CREATE TABLE IF NOT EXISTS assessments (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
		mode TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'running',
		progress REAL NOT NULL DEFAULT 0,
		targets INTEGER NOT NULL DEFAULT 0,
		requests INTEGER NOT NULL DEFAULT 0,
		findings INTEGER NOT NULL DEFAULT 0,
		started_by TEXT NOT NULL DEFAULT 'local-user',
		started_at TEXT NOT NULL,
		finished_at TEXT,
		config_json TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_assessments_project ON assessments(project_id);
	CREATE INDEX IF NOT EXISTS idx_assessments_started ON assessments(started_at DESC);
	CREATE TABLE IF NOT EXISTS findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		check_id TEXT NOT NULL,
		title TEXT NOT NULL,
		severity TEXT NOT NULL,
		confidence TEXT NOT NULL,
		category TEXT NOT NULL,
		endpoint_id INTEGER NOT NULL,
		endpoint_label TEXT NOT NULL,
		project_id INTEGER NOT NULL,
		assessment_id INTEGER NOT NULL,
		evidence TEXT NOT NULL,
		explanation TEXT NOT NULL,
		reproduction TEXT NOT NULL,
		remediation TEXT NOT NULL,
		observations TEXT NOT NULL,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
	CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
	CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings(endpoint_id);
	CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
	CREATE TABLE IF NOT EXISTS secrets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		kind TEXT NOT NULL,
		ref TEXT NOT NULL,
		hint TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		UNIQUE(project_id, name)
	);
	CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
	// v2 (2026-12): endpoint scheme column so plain-HTTP local targets work
	`ALTER TABLE endpoints ADD COLUMN scheme TEXT NOT NULL DEFAULT 'https';`,
	// v3: real HTTP status code of the last active probe (0 = never observed)
	`ALTER TABLE endpoints ADD COLUMN last_status_code INTEGER NOT NULL DEFAULT 0;`,
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	var cur int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	for i, m := range migrations {
		v := i + 1
		if v <= cur {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)`, v, time.Now().UTC().Format(time.RFC3339)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parseTime(s sql.NullString) (*time.Time, error) {
	if !s.Valid || s.String == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ---------- Projects ----------

// CreateProject inserts a project.
func (s *Store) CreateProject(p *types.Project) error {
	now := time.Now().UTC()
	p.CreatedAt, p.UpdatedAt = now, now
	res, err := s.db.Exec(`INSERT INTO projects(name, description, environment, created_at, updated_at) VALUES(?,?,?,?,?)`,
		p.Name, p.Description, string(p.Environment), fmtTime(now), fmtTime(now))
	if err != nil {
		return err
	}
	p.ID, err = res.LastInsertId()
	return err
}

// UpdateProject updates mutable fields.
func (s *Store) UpdateProject(p *types.Project) error {
	p.UpdatedAt = time.Now().UTC()
	_, err := s.db.Exec(`UPDATE projects SET name=?, description=?, environment=?, updated_at=? WHERE id=?`,
		p.Name, p.Description, string(p.Environment), fmtTime(p.UpdatedAt), p.ID)
	return err
}

// GetProject fetches one project.
func (s *Store) GetProject(id int64) (*types.Project, error) {
	row := s.db.QueryRow(`SELECT id, name, description, environment, created_at, updated_at FROM projects WHERE id=?`, id)
	var p types.Project
	var env string
	err := row.Scan(&p.ID, &p.Name, &p.Description, &env, &timeScan{&p.CreatedAt}, &timeScan{&p.UpdatedAt})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Environment = types.Environment(env)
	return &p, nil
}

// ListProjects returns all projects.
func (s *Store) ListProjects() ([]types.Project, error) {
	rows, err := s.db.Query(`SELECT id, name, description, environment, created_at, updated_at FROM projects ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Project
	for rows.Next() {
		var p types.Project
		var env string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &env, &timeScan{&p.CreatedAt}, &timeScan{&p.UpdatedAt}); err != nil {
			return nil, err
		}
		p.Environment = types.Environment(env)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProject removes a project and all dependent rows.
func (s *Store) DeleteProject(id int64) error {
	_, err := s.db.Exec(`DELETE FROM projects WHERE id=?`, id)
	return err
}

// ---------- Targets (authorized hosts) ----------

// Target is an authorized host entry within a project.
type Target struct {
	ID        int64     `json:"id"`
	ProjectID int64     `json:"project_id"`
	Host      string    `json:"host"`
	BaseURL   string    `json:"base_url"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// AddTarget authorizes a host for a project.
func (s *Store) AddTarget(t *Target) error {
	t.Host = strings.ToLower(strings.TrimSpace(t.Host))
	now := time.Now().UTC()
	t.CreatedAt = now
	res, err := s.db.Exec(`INSERT INTO targets(project_id, host, base_url, note, created_at) VALUES(?,?,?,?,?)`,
		t.ProjectID, t.Host, t.BaseURL, t.Note, fmtTime(now))
	if err != nil {
		return err
	}
	t.ID, err = res.LastInsertId()
	return err
}

// ListTargets returns the authorized hosts of a project.
func (s *Store) ListTargets(projectID int64) ([]Target, error) {
	rows, err := s.db.Query(`SELECT id, project_id, host, base_url, note, created_at FROM targets WHERE project_id=? ORDER BY host`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.ID, &t.ProjectID, &t.Host, &t.BaseURL, &t.Note, &timeScan{&t.CreatedAt}); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteTarget removes an authorized host.
func (s *Store) DeleteTarget(id int64) error {
	_, err := s.db.Exec(`DELETE FROM targets WHERE id=?`, id)
	return err
}

// DeleteTargetInProject removes a target only if it belongs to the project.
func (s *Store) DeleteTargetInProject(projectID, id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM targets WHERE id=? AND project_id=?`, id, projectID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteEndpointsInProject removes the listed endpoints that belong to the
// project and returns how many rows were deleted. IDs of other projects are
// silently ignored (never touched).
func (s *Store) DeleteEndpointsInProject(projectID int64, ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var total int64
	for _, id := range ids {
		res, err := tx.Exec(`DELETE FROM endpoints WHERE id=? AND project_id=?`, id, projectID)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, tx.Commit()
}

// ---------- Endpoints ----------

// UpsertEndpoint inserts or updates an endpoint keyed by (project, host, method, path).
func (s *Store) UpsertEndpoint(e *types.Endpoint) error {
	now := time.Now().UTC()
	e.UpdatedAt = now
	var lastTested any
	if e.LastTested != nil {
		lastTested = fmtTime(*e.LastTested)
	}
	scheme := e.Scheme
	if scheme == "" {
		scheme = "https"
	}
	_, err := s.db.Exec(`INSERT INTO endpoints(project_id, host, scheme, method, path, group_name, auth_type, status, last_tested, risk_score, schema_json, source, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project_id, host, method, path) DO UPDATE SET
			group_name=excluded.group_name, schema_json=excluded.schema_json, source=excluded.source, scheme=excluded.scheme, updated_at=excluded.updated_at`,
		e.ProjectID, e.Host, scheme, e.Method, e.Path, e.Group, string(e.AuthType), e.Status, lastTested, e.RiskScore, e.SchemaJSON, e.Source, fmtTime(now), fmtTime(now))
	if err != nil {
		return err
	}
	row := s.db.QueryRow(`SELECT id FROM endpoints WHERE project_id=? AND host=? AND method=? AND path=?`, e.ProjectID, e.Host, e.Method, e.Path)
	return row.Scan(&e.ID)
}

// UpdateEndpointStatus records post-assessment endpoint state.
func (s *Store) UpdateEndpointStatus(id int64, status string, risk int, lastTested time.Time, auth types.AuthType, statusCode int) error {
	_, err := s.db.Exec(`UPDATE endpoints SET status=?, risk_score=?, last_tested=?, auth_type=?, last_status_code=CASE WHEN ?>0 THEN ? ELSE last_status_code END, updated_at=? WHERE id=?`,
		status, risk, fmtTime(lastTested), string(auth), statusCode, statusCode, fmtTime(time.Now().UTC()), id)
	return err
}

// ListEndpoints returns endpoints of a project ordered by host/path.
func (s *Store) ListEndpoints(projectID int64) ([]types.Endpoint, error) {
	return s.queryEndpoints(`SELECT id, project_id, host, scheme, method, path, group_name, auth_type, status, last_tested, risk_score, schema_json, source, created_at, updated_at, last_status_code
		FROM endpoints WHERE project_id=? ORDER BY host, path, method`, projectID)
}

// CountEndpoints counts endpoints in a project.
func (s *Store) CountEndpoints(projectID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM endpoints WHERE project_id=?`, projectID).Scan(&n)
	return n, err
}

// GetEndpoint fetches one endpoint.
func (s *Store) GetEndpoint(id int64) (*types.Endpoint, error) {
	rows, err := s.queryEndpoints(`SELECT id, project_id, host, scheme, method, path, group_name, auth_type, status, last_tested, risk_score, schema_json, source, created_at, updated_at, last_status_code
		FROM endpoints WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

// DeleteEndpoint removes one endpoint.
func (s *Store) DeleteEndpoint(id int64) error {
	_, err := s.db.Exec(`DELETE FROM endpoints WHERE id=?`, id)
	return err
}

func (s *Store) queryEndpoints(q string, args ...any) ([]types.Endpoint, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Endpoint
	for rows.Next() {
		var e types.Endpoint
		var auth, lastTested sql.NullString
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Host, &e.Scheme, &e.Method, &e.Path, &e.Group, &auth, &e.Status, &lastTested, &e.RiskScore, &e.SchemaJSON, &e.Source, &timeScan{&e.CreatedAt}, &timeScan{&e.UpdatedAt}, &e.LastStatusCode); err != nil {
			return nil, err
		}
		e.AuthType = types.AuthType(auth.String)
		if lt, err := parseTime(lastTested); err == nil {
			e.LastTested = lt
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---------- Assessments ----------

// CreateAssessment inserts a new assessment run.
func (s *Store) CreateAssessment(a *types.Assessment) error {
	a.StartedAt = time.Now().UTC()
	res, err := s.db.Exec(`INSERT INTO assessments(project_id, mode, status, progress, targets, requests, findings, started_by, started_at, config_json)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		a.ProjectID, a.Mode, a.Status, a.Progress, a.Targets, a.Requests, a.Findings, a.StartedBy, fmtTime(a.StartedAt), a.ConfigJSON)
	if err != nil {
		return err
	}
	a.ID, err = res.LastInsertId()
	return err
}

// UpdateAssessment persists mutable run state.
func (s *Store) UpdateAssessment(a *types.Assessment) error {
	var finished any
	if a.FinishedAt != nil {
		finished = fmtTime(*a.FinishedAt)
	}
	_, err := s.db.Exec(`UPDATE assessments SET status=?, progress=?, targets=?, requests=?, findings=?, finished_at=?, error=?, config_json=? WHERE id=?`,
		a.Status, a.Progress, a.Targets, a.Requests, a.Findings, finished, a.Error, a.ConfigJSON, a.ID)
	return err
}

// GetAssessment fetches one run.
func (s *Store) GetAssessment(id int64) (*types.Assessment, error) {
	row := s.db.QueryRow(`SELECT id, project_id, mode, status, progress, targets, requests, findings, started_by, started_at, finished_at, config_json, error FROM assessments WHERE id=?`, id)
	var a types.Assessment
	var finished sql.NullString
	err := row.Scan(&a.ID, &a.ProjectID, &a.Mode, &a.Status, &a.Progress, &a.Targets, &a.Requests, &a.Findings, &a.StartedBy, &timeScan{&a.StartedAt}, &finished, &a.ConfigJSON, &a.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if f, err := parseTime(finished); err == nil {
		a.FinishedAt = f
	}
	return &a, nil
}

// ListAssessments returns runs of a project (newest first).
func (s *Store) ListAssessments(projectID int64, limit int) ([]types.Assessment, error) {
	return s.listAssessmentsWhere(`WHERE project_id=?`, projectID, limit)
}

// ListRecentAssessments returns the latest runs across all projects.
func (s *Store) ListRecentAssessments(limit int) ([]types.Assessment, error) {
	return s.listAssessmentsWhere(``, nil, limit)
}

func (s *Store) listAssessmentsWhere(where string, arg any, limit int) ([]types.Assessment, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT id, project_id, mode, status, progress, targets, requests, findings, started_by, started_at, finished_at, config_json, error
		FROM assessments ` + where + ` ORDER BY started_at DESC LIMIT ?`
	var rows *sql.Rows
	var err error
	if arg == nil {
		rows, err = s.db.Query(q, limit)
	} else {
		rows, err = s.db.Query(q, arg, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Assessment
	for rows.Next() {
		var a types.Assessment
		var finished sql.NullString
		if err := rows.Scan(&a.ID, &a.ProjectID, &a.Mode, &a.Status, &a.Progress, &a.Targets, &a.Requests, &a.Findings, &a.StartedBy, &timeScan{&a.StartedAt}, &finished, &a.ConfigJSON, &a.Error); err != nil {
			return nil, err
		}
		if f, err := parseTime(finished); err == nil {
			a.FinishedAt = f
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// timeScan adapts a *time.Time so database/sql can scan TEXT timestamps
// (modernc sqlite returns strings) as well as native time values.
type timeScan struct{ t *time.Time }

func (h *timeScan) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		t, err := time.Parse(time.RFC3339, x)
		if err != nil {
			return err
		}
		*h.t = t
	case []byte:
		t, err := time.Parse(time.RFC3339, string(x))
		if err != nil {
			return err
		}
		*h.t = t
	case time.Time:
		*h.t = x
	default:
		return fmt.Errorf("unsupported time value %T", v)
	}
	return nil
}

// ---------- Findings ----------

// AddFinding inserts a finding.
func (s *Store) AddFinding(f *types.Finding) error {
	f.CreatedAt = time.Now().UTC()
	res, err := s.db.Exec(`INSERT INTO findings(check_id, title, severity, confidence, category, endpoint_id, endpoint_label, project_id, assessment_id, evidence, explanation, reproduction, remediation, observations, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.CheckID, f.Title, string(f.Severity), string(f.Confidence), f.Category, f.EndpointID, f.EndpointLabel, f.ProjectID, f.AssessmentID, f.Evidence, f.Explanation, f.Reproduction, f.Remediation, f.Observations, fmtTime(f.CreatedAt))
	if err != nil {
		return err
	}
	f.ID, err = res.LastInsertId()
	return err
}

// FindingFilter narrows finding queries.
type FindingFilter struct {
	ProjectID    int64
	AssessmentID int64
	EndpointID   int64
	Severity     string
	Category     string
	CheckID      string
	Q            string
	Limit        int
	Offset       int
}

// ListFindings returns findings matching a filter.
func (s *Store) ListFindings(fl FindingFilter) ([]types.Finding, error) {
	q := strings.Builder{}
	q.WriteString(`SELECT id, check_id, title, severity, confidence, category, endpoint_id, endpoint_label, project_id, assessment_id, evidence, explanation, reproduction, remediation, observations, created_at FROM findings WHERE 1=1`)
	var args []any
	if fl.ProjectID > 0 {
		q.WriteString(` AND project_id=?`)
		args = append(args, fl.ProjectID)
	}
	if fl.AssessmentID > 0 {
		q.WriteString(` AND assessment_id=?`)
		args = append(args, fl.AssessmentID)
	}
	if fl.EndpointID > 0 {
		q.WriteString(` AND endpoint_id=?`)
		args = append(args, fl.EndpointID)
	}
	if fl.Severity != "" {
		q.WriteString(` AND severity=?`)
		args = append(args, fl.Severity)
	}
	if fl.Category != "" {
		q.WriteString(` AND category=?`)
		args = append(args, fl.Category)
	}
	if fl.CheckID != "" {
		q.WriteString(` AND check_id=?`)
		args = append(args, fl.CheckID)
	}
	if fl.Q != "" {
		q.WriteString(` AND (title LIKE ? OR endpoint_label LIKE ? OR check_id LIKE ?)`)
		like := "%" + fl.Q + "%"
		args = append(args, like, like, like)
	}
	q.WriteString(` ORDER BY created_at DESC, id DESC`)
	if fl.Limit <= 0 || fl.Limit > 500 {
		fl.Limit = 100
	}
	q.WriteString(` LIMIT ? OFFSET ?`)
	args = append(args, fl.Limit, fl.Offset)
	return s.queryFindings(q.String(), args...)
}

// CountFindings counts findings matching a filter (ignores paging).
func (s *Store) CountFindings(fl FindingFilter) (int, error) {
	where := strings.Builder{}
	where.WriteString(` WHERE 1=1`)
	var args []any
	if fl.ProjectID > 0 {
		where.WriteString(` AND project_id=?`)
		args = append(args, fl.ProjectID)
	}
	if fl.AssessmentID > 0 {
		where.WriteString(` AND assessment_id=?`)
		args = append(args, fl.AssessmentID)
	}
	if fl.EndpointID > 0 {
		where.WriteString(` AND endpoint_id=?`)
		args = append(args, fl.EndpointID)
	}
	if fl.Severity != "" {
		where.WriteString(` AND severity=?`)
		args = append(args, fl.Severity)
	}
	if fl.Category != "" {
		where.WriteString(` AND category=?`)
		args = append(args, fl.Category)
	}
	if fl.Q != "" {
		where.WriteString(` AND (title LIKE ? OR endpoint_label LIKE ? OR check_id LIKE ?)`)
		like := "%" + fl.Q + "%"
		args = append(args, like, like, like)
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM findings`+where.String(), args...).Scan(&n)
	return n, err
}

// GetFinding fetches one finding.
func (s *Store) GetFinding(id int64) (*types.Finding, error) {
	rows, err := s.queryFindings(`SELECT id, check_id, title, severity, confidence, category, endpoint_id, endpoint_label, project_id, assessment_id, evidence, explanation, reproduction, remediation, observations, created_at FROM findings WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

func (s *Store) queryFindings(q string, args ...any) ([]types.Finding, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Finding
	for rows.Next() {
		var f types.Finding
		var sev, conf string
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Title, &sev, &conf, &f.Category, &f.EndpointID, &f.EndpointLabel, &f.ProjectID, &f.AssessmentID, &f.Evidence, &f.Explanation, &f.Reproduction, &f.Remediation, &f.Observations, &timeScan{&f.CreatedAt}); err != nil {
			return nil, err
		}
		f.Severity, f.Confidence = types.Severity(sev), types.Confidence(conf)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ---------- Secrets (references only; values live in the OS key store) ----------

// UpsertSecretRef records a credential reference (never the value).
func (s *Store) UpsertSecretRef(projectID int64, name, kind, ref, hint string) (int64, error) {
	now := time.Now().UTC()
	_, err := s.db.Exec(`INSERT INTO secrets(project_id, name, kind, ref, hint, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(project_id, name) DO UPDATE SET kind=excluded.kind, ref=excluded.ref, hint=excluded.hint, updated_at=excluded.updated_at`,
		projectID, name, kind, ref, hint, fmtTime(now), fmtTime(now))
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(`SELECT id FROM secrets WHERE project_id=? AND name=?`, projectID, name).Scan(&id)
	return id, err
}

// ListSecretRefs returns credential references of a project.
func (s *Store) ListSecretRefs(projectID int64) ([]types.SecretRef, error) {
	rows, err := s.db.Query(`SELECT id, project_id, name, kind, ref, hint, created_at, updated_at FROM secrets WHERE project_id=? ORDER BY name`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.SecretRef
	for rows.Next() {
		var r types.SecretRef
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.Name, &r.Kind, &r.Ref, &r.Hint, &timeScan{&r.CreatedAt}, &timeScan{&r.UpdatedAt}); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteSecretRef removes a credential reference.
func (s *Store) DeleteSecretRef(projectID int64, id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM secrets WHERE id=? AND project_id=?`, id, projectID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ---------- Settings ----------

// GetSetting reads a settings value, returning "" when absent.
func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting writes a settings value.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---------- Retention ----------

// ApplyRetention deletes findings, assessments and untested endpoints older
// than retentionDays, returning the number of removed rows.
func (s *Store) ApplyRetention(retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339)
	var total int64
	for _, q := range []string{
		`DELETE FROM findings WHERE created_at < ?`,
		`DELETE FROM assessments WHERE started_at < ?`,
	} {
		res, err := s.db.Exec(q, cutoff)
		if err != nil {
			return total, err
		}
		if n, err := res.RowsAffected(); err == nil {
			total += n
		}
	}
	return total, nil
}

// PurgeAll clears every table (used by "delete all history").
func (s *Store) PurgeAll() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, t := range []string{"findings", "assessments", "endpoints", "secrets", "targets", "projects"} {
		if _, err := tx.Exec(`DELETE FROM ` + t); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// EndpointFilter selects, sorts and pages the endpoint inventory.
type EndpointFilter struct {
	ProjectID int64
	Q         string // substring match on host/path/group
	Method    string
	Status    string // pending | tested | error
	Auth      string
	Sort      string // whitelisted column; default host,path,method
	Desc      bool
	Limit     int // 0 = no limit
	Offset    int
}

var endpointSortCols = map[string]string{
	"host": "host", "method": "method", "path": "path", "auth_type": "auth_type",
	"status": "status", "risk_score": "risk_score", "last_tested": "last_tested",
	"last_status_code": "last_status_code", "group": "group_name",
}

// ListEndpointsPage returns one page of endpoints plus the total number of
// rows matching the filter (ignoring Limit/Offset).
func (s *Store) ListEndpointsPage(f EndpointFilter) ([]types.Endpoint, int, error) {
	where := []string{"project_id=?"}
	args := []any{f.ProjectID}
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(q) + "%"
		where = append(where, `(host LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\' OR group_name LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like)
	}
	if f.Method != "" {
		where = append(where, "method=?")
		args = append(args, strings.ToUpper(f.Method))
	}
	if f.Status != "" {
		where = append(where, "status=?")
		args = append(args, f.Status)
	}
	if f.Auth != "" {
		where = append(where, "auth_type=?")
		args = append(args, f.Auth)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM endpoints WHERE "+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := "host, path, method"
	if col, ok := endpointSortCols[f.Sort]; ok {
		dir := "ASC"
		if f.Desc {
			dir = "DESC"
		}
		order = col + " " + dir + ", host, path, method"
	}
	q := `SELECT id, project_id, host, scheme, method, path, group_name, auth_type, status, last_tested, risk_score, schema_json, source, created_at, updated_at, last_status_code
		FROM endpoints WHERE ` + w + " ORDER BY " + order
	if f.Limit > 0 {
		q += " LIMIT ? OFFSET ?"
		args = append(args, f.Limit, max(0, f.Offset))
	}
	eps, err := s.queryEndpoints(q, args...)
	return eps, total, err
}
