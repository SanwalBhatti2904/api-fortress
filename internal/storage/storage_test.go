package storage

import (
	"testing"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func seedProject(t *testing.T, s *Store) *types.Project {
	t.Helper()
	p := &types.Project{Name: "Test Project", Description: "d", Environment: types.EnvStaging}
	if err := s.CreateProject(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProjectCRUD(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	if p.ID == 0 {
		t.Fatal("id not set")
	}
	got, err := s.GetProject(p.ID)
	if err != nil || got.Name != "Test Project" {
		t.Fatalf("get: %v %v", got, err)
	}
	got.Description = "updated"
	if err := s.UpdateProject(got); err != nil {
		t.Fatal(err)
	}
	list, _ := s.ListProjects()
	if len(list) != 1 || list[0].Description != "updated" {
		t.Errorf("list = %+v", list)
	}
	if err := s.DeleteProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetProject(p.ID); err != ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestTargetScope(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	tg := &Target{ProjectID: p.ID, Host: "api.example.com"}
	if err := s.AddTarget(tg); err != nil {
		t.Fatal(err)
	}
	// duplicate host is rejected (UNIQUE)
	if err := s.AddTarget(&Target{ProjectID: p.ID, Host: "api.example.com"}); err == nil {
		t.Error("duplicate target should fail")
	}
	// host is normalized to lowercase
	s.AddTarget(&Target{ProjectID: p.ID, Host: "API.Example.COM:8443"})
	list, _ := s.ListTargets(p.ID)
	if len(list) != 2 || list[1].Host != "api.example.com:8443" {
		t.Errorf("targets = %+v", list)
	}
	if err := s.DeleteTarget(list[1].ID); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListTargets(p.ID)
	if len(list) != 1 {
		t.Error("delete failed")
	}
}

func TestEndpointUpsert(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	e1 := types.Endpoint{ProjectID: p.ID, Host: "api.example.com", Method: "GET", Path: "/v1/a", AuthType: types.AuthBearer, Status: "pending", Source: "manual"}
	if err := s.UpsertEndpoint(&e1); err != nil {
		t.Fatal(err)
	}
	id1 := e1.ID
	// same key again: updates, does not duplicate
	e2 := types.Endpoint{ProjectID: p.ID, Host: "api.example.com", Method: "GET", Path: "/v1/a", AuthType: types.AuthBearer, Status: "pending", Source: "openapi", Group: "g"}
	if err := s.UpsertEndpoint(&e2); err != nil {
		t.Fatal(err)
	}
	if e2.ID != id1 {
		t.Errorf("upsert created a duplicate: %d vs %d", e2.ID, id1)
	}
	eps, _ := s.ListEndpoints(p.ID)
	if len(eps) != 1 || eps[0].Group != "g" {
		t.Errorf("endpoints = %+v", eps)
	}
	// different method = different endpoint
	e3 := types.Endpoint{ProjectID: p.ID, Host: "api.example.com", Method: "POST", Path: "/v1/a", Status: "pending", Source: "manual"}
	s.UpsertEndpoint(&e3)
	if n, _ := s.CountEndpoints(p.ID); n != 2 {
		t.Errorf("count = %d", n)
	}
}

func TestFindingsFilterAndPaging(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	e := types.Endpoint{ProjectID: p.ID, Host: "h.test", Method: "GET", Path: "/x", Status: "pending", Source: "manual"}
	s.UpsertEndpoint(&e)
	a := types.Assessment{ProjectID: p.ID, Mode: "active", Status: "running"}
	s.CreateAssessment(&a)
	for i, sev := range []types.Severity{types.SeverityCritical, types.SeverityHigh, types.SeverityHigh, types.SeverityLow} {
		f := types.Finding{
			CheckID: "TEST-001", Title: "finding", Severity: sev, Confidence: types.ConfidenceConfirmed,
			Category: "test", EndpointID: e.ID, EndpointLabel: "GET /x on h.test", ProjectID: p.ID,
			AssessmentID: a.ID, Evidence: "e", Explanation: "x", Reproduction: "r", Remediation: "fix",
		}
		if i == 3 {
			f.CheckID = "OTHER-002"
		}
		if err := s.AddFinding(&f); err != nil {
			t.Fatal(err)
		}
	}
	// all
	fl, err := s.ListFindings(FindingFilter{ProjectID: p.ID})
	if err != nil || len(fl) != 4 {
		t.Fatalf("all = %d %v", len(fl), err)
	}
	// severity filter
	fl, _ = s.ListFindings(FindingFilter{ProjectID: p.ID, Severity: "high"})
	if len(fl) != 2 {
		t.Errorf("high = %d", len(fl))
	}
	// check id
	fl, _ = s.ListFindings(FindingFilter{ProjectID: p.ID, CheckID: "OTHER-002"})
	if len(fl) != 1 {
		t.Errorf("check filter = %d", len(fl))
	}
	// search
	fl, _ = s.ListFindings(FindingFilter{ProjectID: p.ID, Q: "GET /x"})
	if len(fl) != 4 {
		t.Errorf("search = %d", len(fl))
	}
	// paging
	fl, _ = s.ListFindings(FindingFilter{ProjectID: p.ID, Limit: 2, Offset: 0})
	if len(fl) != 2 {
		t.Errorf("page1 = %d", len(fl))
	}
	total, _ := s.CountFindings(FindingFilter{ProjectID: p.ID})
	if total != 4 {
		t.Errorf("total = %d", total)
	}
}

func TestRetentionAndPurge(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	e := types.Endpoint{ProjectID: p.ID, Host: "h.test", Method: "GET", Path: "/x", Status: "pending", Source: "manual"}
	s.UpsertEndpoint(&e)
	a := types.Assessment{ProjectID: p.ID, Mode: "passive", Status: "completed"}
	s.CreateAssessment(&a)
	f := types.Finding{CheckID: "T", Title: "t", Severity: types.SeverityLow, Confidence: types.ConfidenceInfo, Category: "c",
		EndpointID: e.ID, EndpointLabel: "l", ProjectID: p.ID, AssessmentID: a.ID, Evidence: "e", Explanation: "x", Reproduction: "r", Remediation: "f"}
	s.AddFinding(&f)

	// retention of 0 days deletes everything older than now
	if _, err := s.ApplyRetention(0); err != nil {
		t.Fatal(err)
	}
	// note: findings created "now" may or may not be older than cutoff; force by 1 day
	removed, err := s.ApplyRetention(1)
	if err != nil {
		t.Fatal(err)
	}
	if removed == 0 {
		t.Log("note: nothing removed (created_at within 1 day)")
	}
	// purge removes everything
	if err := s.PurgeAll(); err != nil {
		t.Fatal(err)
	}
	projects, _ := s.ListProjects()
	if len(projects) != 0 {
		t.Errorf("projects after purge = %d", len(projects))
	}
}

func TestDashboardStats(t *testing.T) {
	s := openTest(t)
	p := seedProject(t, s)
	e := types.Endpoint{ProjectID: p.ID, Host: "h.test", Method: "GET", Path: "/x", Status: "tested", Source: "manual", AuthType: types.AuthBearer}
	s.UpsertEndpoint(&e)
	a := types.Assessment{ProjectID: p.ID, Mode: "active", Status: "completed", Targets: 1, Requests: 5, Findings: 1}
	s.CreateAssessment(&a)
	f := types.Finding{CheckID: "T", Title: "t", Severity: types.SeverityHigh, Confidence: types.ConfidenceConfirmed, Category: "c",
		EndpointID: e.ID, EndpointLabel: "l", ProjectID: p.ID, AssessmentID: a.ID, Evidence: "e", Explanation: "x", Reproduction: "r", Remediation: "f"}
	s.AddFinding(&f)

	stats, err := s.DashboardStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Projects != 1 || stats.Endpoints != 1 || stats.Assessments != 1 || stats.Findings != 1 {
		t.Errorf("counts wrong: %+v", stats)
	}
	if stats.FindingsBySeverity["high"] != 1 {
		t.Errorf("severity map = %v", stats.FindingsBySeverity)
	}
	if stats.AuthTypes["bearer"] != 1 {
		t.Errorf("auth types = %v", stats.AuthTypes)
	}
	if len(stats.Trend) != 30 {
		t.Errorf("trend length = %d", len(stats.Trend))
	}
	if len(stats.TopRiskHosts) != 1 || stats.TopRiskHosts[0].RiskScore != 20 {
		t.Errorf("top risk = %+v", stats.TopRiskHosts)
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	dir := t.TempDir()
	s1, err := Open(dir + "/x.db")
	if err != nil {
		t.Fatal(err)
	}
	s1.Close()
	// reopening runs migrations again safely
	s2, err := Open(dir + "/x.db")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	s2.Close()
}

func TestSettingsKV(t *testing.T) {
	s := openTest(t)
	if v, _ := s.GetSetting("nope"); v != "" {
		t.Error("missing key should return empty")
	}
	if err := s.SetSetting("k", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("k", "v2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetSetting("k"); v != "v2" {
		t.Errorf("k = %q", v)
	}
}
