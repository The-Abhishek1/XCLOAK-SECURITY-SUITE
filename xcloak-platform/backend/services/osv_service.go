package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"xcloak-platform/database"
)

const maxOSVResponse = 8 << 20
const maxOSVDetailFetches = 40

var osvClient = osvProvider{
	base: "https://api.osv.dev/v1",
	client: &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	},
}

type cachedOSVAdvisory struct {
	advisory  osvAdvisory
	expiresAt time.Time
}

var (
	osvCacheMu sync.RWMutex
	osvCache   = map[string]cachedOSVAdvisory{}
)
var osvIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type osvProvider struct {
	base   string
	client *http.Client
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvBatchResponse struct {
	Results []*struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAdvisory struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"`
	Severity  []osvSeverity `json:"severity"`
	Withdrawn string        `json:"withdrawn"`
	Affected  []struct {
		Package osvPackage `json:"package"`
	} `json:"affected"`
}

func (p osvProvider) request(ctx context.Context, method, path string, body []byte, target any) error {
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OSV returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxOSVResponse || json.Unmarshal(data, target) != nil {
		return errors.New("invalid or oversized OSV response")
	}
	return nil
}

// OSV pagination tokens belong to individual queries. Send only unfinished
// queries on subsequent requests and keep their original result positions.
func (p osvProvider) query(ctx context.Context, queries []osvQuery) ([][]string, error) {
	const batchSize = 500
	const maxPages = 12
	results := make([][]string, len(queries))
	for start := 0; start < len(queries); start += batchSize {
		var pending []int
		for index := start; index < min(start+batchSize, len(queries)); index++ {
			pending = append(pending, index)
		}
		for range maxPages {
			if len(pending) == 0 {
				break
			}
			batch := make([]osvQuery, 0, len(pending))
			for _, index := range pending {
				batch = append(batch, queries[index])
			}
			body, err := json.Marshal(struct {
				Queries []osvQuery `json:"queries"`
			}{batch})
			if err != nil {
				return nil, err
			}
			var parsed osvBatchResponse
			if err := p.request(ctx, http.MethodPost, "/querybatch", body, &parsed); err != nil {
				return nil, err
			}
			if len(parsed.Results) != len(pending) {
				return nil, errors.New("OSV returned an incomplete batch")
			}
			next := pending[:0]
			for i, entry := range parsed.Results {
				index := pending[i]
				if entry == nil {
					return nil, errors.New("OSV returned a null package result")
				}
				for _, v := range entry.Vulns {
					if !osvIDPattern.MatchString(v.ID) {
						return nil, errors.New("OSV returned an invalid advisory identifier")
					}
					results[index] = append(results[index], v.ID)
				}
				if token := entry.NextPageToken; token != "" {
					if len(token) > 4096 || token == queries[index].PageToken {
						return nil, errors.New("OSV returned an invalid continuation token")
					}
					queries[index].PageToken = token
					next = append(next, index)
				}
			}
			pending = next
		}
		if len(pending) != 0 {
			return nil, errors.New("OSV pagination is incomplete")
		}
	}
	return results, nil
}

func (p osvProvider) details(ctx context.Context, matches [][]string) (map[string]osvAdvisory, error) {
	unique := make(map[string]bool)
	var ids []string
	for _, group := range matches {
		for _, id := range group {
			if !unique[id] {
				ids = append(ids, id)
				unique[id] = true
			}
		}
	}
	if len(ids) > maxOSVDetailFetches {
		// Prioritize actionable distro security notices (USN/DSA/DLA) and CISA KEV CVEs,
		// then most recent CVEs descending so large Ubuntu desktops stay fast and high-signal.
		kevSet := loadKEVSet()
		priority := make(map[string]int, len(ids))
		for _, id := range ids {
			switch {
			case strings.HasPrefix(id, "USN-"), strings.HasPrefix(id, "DSA-"), strings.HasPrefix(id, "DLA-"):
				priority[id] = 0
			case kevSet[strings.TrimPrefix(strings.TrimPrefix(id, "UBUNTU-"), "DEBIAN-")]:
				priority[id] = 1
			default:
				priority[id] = 2
			}
		}
		sort.Slice(ids, func(i, j int) bool {
			pi, pj := priority[ids[i]], priority[ids[j]]
			if pi != pj {
				return pi < pj
			}
			return ids[i] > ids[j]
		})
		ids = ids[:maxOSVDetailFetches]
	}

	details := make(map[string]osvAdvisory, len(ids))
	useCache := p.base == osvClient.base
	now := time.Now()
	var toFetch []string
	if useCache {
		osvCacheMu.RLock()
		for _, id := range ids {
			if entry, ok := osvCache[id]; ok && now.Before(entry.expiresAt) {
				details[id] = entry.advisory
			} else {
				toFetch = append(toFetch, id)
			}
		}
		osvCacheMu.RUnlock()
	} else {
		toFetch = ids
	}

	if len(toFetch) == 0 {
		return details, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fetched := make([]osvAdvisory, len(toFetch))
	var group sync.WaitGroup
	var first sync.Once
	var failure error
	workers := min(12, len(toFetch))
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := worker; i < len(toFetch) && ctx.Err() == nil; i += workers {
				err := p.request(ctx, http.MethodGet, "/vulns/"+toFetch[i], nil, &fetched[i])
				if err == nil && fetched[i].ID != toFetch[i] {
					err = errors.New("OSV returned a different advisory")
				}
				if err != nil {
					first.Do(func() { failure = err; cancel() })
					return
				}
			}
		}()
	}
	group.Wait()
	if failure != nil {
		return nil, failure
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expiresAt := time.Now().Add(6 * time.Hour)
	if useCache {
		osvCacheMu.Lock()
	}
	for i, id := range toFetch {
		details[id] = fetched[i]
		if useCache {
			osvCache[id] = cachedOSVAdvisory{advisory: fetched[i], expiresAt: expiresAt}
		}
	}
	if useCache {
		osvCacheMu.Unlock()
	}
	return details, nil
}

func loadKEVSet() map[string]bool {
	set := map[string]bool{}
	if database.DB == nil {
		return set
	}
	rows, err := database.DB.Query(`SELECT cve_id FROM kev_cache`)
	if err != nil {
		return set
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		if rows.Scan(&cve) == nil && cve != "" {
			set[cve] = true
		}
	}
	return set
}

func (d osvAdvisory) cveAlias() string {
	for _, candidate := range append(append([]string{d.ID}, d.Aliases...), d.Upstream...) {
		candidate = strings.TrimPrefix(candidate, "DEBIAN-")
		candidate = strings.TrimPrefix(candidate, "UBUNTU-")
		if cveIDPattern.MatchString(candidate) && len(candidate) <= 100 {
			return candidate
		}
	}
	return d.ID
}

func (d osvAdvisory) advisorySeverity() string {
	for _, s := range d.Severity {
		switch strings.ToLower(strings.TrimSpace(s.Score)) {
		case "critical":
			return "critical"
		case "high":
			return "high"
		case "medium", "moderate":
			return "medium"
		case "low", "negligible":
			return "low"
		}
	}
	return ""
}

func (d osvAdvisory) appliesTo(pkg osvPackage) bool {
	for _, entry := range d.Affected {
		if entry.Package == pkg {
			return true
		}
	}
	return false
}
