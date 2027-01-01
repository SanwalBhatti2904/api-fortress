package storage

import (
	"database/sql"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// DashboardStats aggregates all dashboard figures in one call.
func (s *Store) DashboardStats() (*types.DashboardStats, error) {
	d := &types.DashboardStats{
		FindingsBySeverity: map[string]int{},
		AuthTypes:          map[string]int{},
		StatusDist:         map[string]int{},
		HTTPStatusDist:     map[string]int{},
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM projects`).Scan(&d.Projects); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM endpoints`).Scan(&d.Endpoints); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assessments`).Scan(&d.Assessments); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&d.Findings); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(requests),0) FROM assessments`).Scan(&d.RequestsTotal); err != nil {
		return nil, err
	}

	// severity distribution
	rows, err := s.db.Query(`SELECT severity, COUNT(*) FROM findings GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			rows.Close()
			return nil, err
		}
		d.FindingsBySeverity[sev] = n
	}
	rows.Close()

	// auth type distribution (endpoints)
	rows, err = s.db.Query(`SELECT auth_type, COUNT(*) FROM endpoints GROUP BY auth_type`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a string
		var n int
		if err := rows.Scan(&a, &n); err != nil {
			rows.Close()
			return nil, err
		}
		d.AuthTypes[a] = n
	}
	rows.Close()

	// HTTP status distribution (per-endpoint last-known status buckets)
	rows, err = s.db.Query(`SELECT
		CASE
			WHEN status='pending' THEN 'pending'
			WHEN status='error' THEN 'error'
			ELSE 'tested'
		END, COUNT(*) FROM endpoints GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		d.StatusDist[st] = n
	}
	rows.Close()

	// real HTTP status-code distribution (last active probe per endpoint)
	hrows, err := s.db.Query(`SELECT CASE
			WHEN last_status_code BETWEEN 200 AND 299 THEN '2xx'
			WHEN last_status_code BETWEEN 300 AND 399 THEN '3xx'
			WHEN last_status_code BETWEEN 400 AND 499 THEN '4xx'
			WHEN last_status_code BETWEEN 500 AND 599 THEN '5xx'
			ELSE 'none' END AS bucket, COUNT(*) FROM endpoints GROUP BY bucket`)
	if err != nil {
		return nil, err
	}
	for hrows.Next() {
		var b string
		var n int
		if err := hrows.Scan(&b, &n); err != nil {
			hrows.Close()
			return nil, err
		}
		d.HTTPStatusDist[b] = n
	}
	hrows.Close()

	// last assessment time
	var lastAssess sql.NullString
	if err := s.db.QueryRow(`SELECT MAX(started_at) FROM assessments`).Scan(&lastAssess); err == nil {
		if t, err := parseTime(lastAssess); err == nil && t != nil {
			d.LastAssessmentAt = t
		}
	}

	// recent runs
	d.RecentRuns, err = s.ListRecentAssessments(8)
	if err != nil {
		return nil, err
	}

	// top risk hosts
	d.TopRiskHosts, err = s.hostRiskRows()
	if err != nil {
		return nil, err
	}

	// 30-day trend
	d.Trend = s.trend30()
	return d, nil
}

func (s *Store) hostRiskRows() ([]types.HostRisk, error) {
	// endpoint counts + last tested per host
	rows, err := s.db.Query(`SELECT host, COUNT(*), MAX(last_tested) FROM endpoints GROUP BY host`)
	if err != nil {
		return nil, err
	}
	eps := map[string]int{}
	last := map[string]*time.Time{}
	for rows.Next() {
		var h string
		var n int
		var lt sql.NullString
		if err := rows.Scan(&h, &n, &lt); err != nil {
			rows.Close()
			return nil, err
		}
		eps[h] = n
		if t, err := parseTime(lt); err == nil && t != nil {
			last[h] = t
		}
	}
	rows.Close()

	// findings per host
	frows, err := s.db.Query(`SELECT e.host,
			SUM(CASE WHEN f.severity='critical' THEN 1 ELSE 0 END) critical,
			SUM(CASE WHEN f.severity='high' THEN 1 ELSE 0 END) high,
			SUM(CASE WHEN f.severity='medium' THEN 1 ELSE 0 END) medium,
			SUM(CASE WHEN f.severity='low' THEN 1 ELSE 0 END) low,
			SUM(CASE WHEN f.severity='info' THEN 1 ELSE 0 END) info,
			COUNT(*) total
		FROM findings f JOIN endpoints e ON e.id = f.endpoint_id GROUP BY e.host`)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	var out []types.HostRisk
	hostList := []string{}
	for frows.Next() {
		var r types.HostRisk
		var lt *time.Time
		if err := frows.Scan(&r.Host, &r.Critical, &r.High, &r.Medium, &r.Low, &r.Info, &r.Findings); err != nil {
			return nil, err
		}
		lt = last[r.Host]
		r.Endpoints = eps[r.Host]
		r.LastAssessed = lt
		r.RiskScore = RiskScore(r.Critical, r.High, r.Medium, r.Low)
		r.RiskClass = types.RiskClass(r.RiskScore)
		hostList = append(hostList, r.Host)
		out = append(out, r)
	}
	if err := frows.Err(); err != nil {
		return nil, err
	}
	frows.Close() // release the connection before running nested queries
	// auth types per host (after closing rows: single-connection safe)
	for i, h := range hostList {
		out[i].AuthTypes = s.hostAuthTypes(h)
	}
	return out, nil
}

// RiskScore computes a 0..100 score from severity counts.
func RiskScore(critical, high, medium, low int) int {
	raw := critical*40 + high*20 + medium*8 + low*3
	if raw > 100 {
		raw = 100
	}
	return raw
}

func (s *Store) hostAuthTypes(host string) []string {
	rows, err := s.db.Query(`SELECT DISTINCT auth_type FROM endpoints WHERE host=?`, host)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a sql.NullString
		if err := rows.Scan(&a); err == nil && a.Valid {
			out = append(out, a.String)
		}
	}
	return out
}

// trend30 returns per-day assessment and finding counts for the last 30 days.
func (s *Store) trend30() []types.TrendPoint {
	now := time.Now().UTC()
	days := make([]types.TrendPoint, 30)
	index := map[string]int{}
	for i := 0; i < 30; i++ {
		day := now.AddDate(0, 0, -(29 - i)).Format("2006-01-02")
		days[i] = types.TrendPoint{Day: day}
		index[day] = i
	}
	rows, err := s.db.Query(`SELECT substr(started_at,1,10) d, COUNT(*) FROM assessments GROUP BY d`)
	if err == nil {
		for rows.Next() {
			var d string
			var n int
			if rows.Scan(&d, &n) == nil {
				if i, ok := index[d]; ok {
					days[i].Assessments = n
				}
			}
		}
		rows.Close()
	}
	rows, err = s.db.Query(`SELECT substr(created_at,1,10) d, COUNT(*) FROM findings GROUP BY d`)
	if err == nil {
		for rows.Next() {
			var d string
			var n int
			if rows.Scan(&d, &n) == nil {
				if i, ok := index[d]; ok {
					days[i].Findings = n
				}
			}
		}
		rows.Close()
	}
	return days
}
