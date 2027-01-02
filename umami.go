package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type UmamiItem struct {
	Referer string `json:"referer"`
	Count   int64  `json:"count"`
}

type UmamiResult struct {
	Items   []UmamiItem `json:"items"`
	Range   string      `json:"range"`
	Website string      `json:"website"`
}

type UmamiStats struct {
	Pageviews int64 `json:"pageviews"`
	Visitors  int64 `json:"visitors"`
	Visits    int64 `json:"visits"`
	Bounces   int64 `json:"bounces"`
	TotalTime int64 `json:"totaltime"`
}

type UmamiSiteStats struct {
	Name      string `json:"name"`
	WebsiteID string `json:"website_id"`
	Pageviews int64  `json:"pageviews"`
	Visitors  int64  `json:"visitors"`
	Visits    int64  `json:"visits"`
	Bounces   int64  `json:"bounces"`
	TotalTime int64  `json:"totaltime"`
	Error     string `json:"error,omitempty"`
}

type UmamiPoint struct {
	X         string `json:"x"`
	Pageviews int64  `json:"pageviews"`
	Visitors  int64  `json:"visitors"`
}

type UmamiOverview struct {
	Range    string           `json:"range"`
	Site     string           `json:"site"`
	Unit     string           `json:"unit"`
	Totals   UmamiStats       `json:"totals"`
	Sites    []UmamiSiteStats `json:"sites"`
	Series   []UmamiPoint     `json:"series"`
	Referers []UmamiItem      `json:"referers"`
}

type UmamiClient struct {
	http          *http.Client
	mu            sync.Mutex
	cache         map[string]umamiCache
	overviewCache map[string]umamiOverviewCache
}

type umamiCache struct {
	at     time.Time
	result UmamiResult
}

type umamiOverviewCache struct {
	at     time.Time
	result UmamiOverview
}

func NewUmamiClient() *UmamiClient {
	return &UmamiClient{
		http:          &http.Client{Timeout: 10 * time.Second},
		cache:         map[string]umamiCache{},
		overviewCache: map[string]umamiOverviewCache{},
	}
}

func umamiWindow(rangeName string, now time.Time) (int64, int64) {
	end := now.UnixMilli()
	switch rangeName {
	case "today":
		y, m, d := now.Date()
		start := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
		return start.UnixMilli(), end
	case "24h":
		return now.Add(-24 * time.Hour).UnixMilli(), end
	case "30d":
		return now.Add(-30 * 24 * time.Hour).UnixMilli(), end
	default:
		return now.Add(-7 * 24 * time.Hour).UnixMilli(), end
	}
}

func (c *UmamiClient) FetchReferersForSite(ctx context.Context, cfg UmamiConfig, siteSelector string, rangeName string, limit int, force bool) (UmamiResult, error) {
	cfg = normalizeUmami(cfg)
	if cfg.BaseURL == "" {
		return UmamiResult{}, errors.New("umami base_url is not configured")
	}
	if len(cfg.Sites) == 0 {
		return c.FetchReferers(ctx, cfg, rangeName, limit, force)
	}
	sel := strings.TrimSpace(siteSelector)
	if sel != "" && sel != "all" {
		for _, s := range cfg.Sites {
			if s.WebsiteID == sel || s.ShareID == sel || s.Name == sel {
				sub := cfg
				sub.WebsiteID = s.WebsiteID
				sub.ShareID = s.ShareID
				sub.Sites = nil
				return c.FetchReferers(ctx, sub, rangeName, limit, force)
			}
		}
		return UmamiResult{}, errors.New("umami site not found")
	}
	if len(cfg.Sites) == 1 {
		sub := cfg
		sub.WebsiteID = cfg.Sites[0].WebsiteID
		sub.ShareID = cfg.Sites[0].ShareID
		sub.Sites = nil
		return c.FetchReferers(ctx, sub, rangeName, limit, force)
	}
	if rangeName != "today" && rangeName != "24h" && rangeName != "7d" && rangeName != "30d" {
		rangeName = "7d"
	}
	if limit < 1 || limit > 200 {
		limit = 50
	}
	merged := map[string]int64{}
	var lastErr error
	succeeded := 0
	for _, s := range cfg.Sites {
		sub := cfg
		sub.WebsiteID = s.WebsiteID
		sub.ShareID = s.ShareID
		sub.Sites = nil
		res, err := c.FetchReferers(ctx, sub, rangeName, limit, force)
		if err != nil {
			lastErr = err
			continue
		}
		succeeded++
		for _, item := range res.Items {
			merged[item.Referer] += item.Count
		}
	}
	if succeeded == 0 {
		if lastErr != nil {
			return UmamiResult{}, lastErr
		}
		return UmamiResult{}, errors.New("no umami site responded")
	}
	items := make([]UmamiItem, 0, len(merged))
	for ref, cnt := range merged {
		items = append(items, UmamiItem{Referer: ref, Count: cnt})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Referer < items[j].Referer
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return UmamiResult{Items: items, Range: rangeName, Website: "all"}, nil
}

func (c *UmamiClient) resolveAuthHeaders(ctx context.Context, cfg UmamiConfig) (map[string]string, string, error) {
	headers := map[string]string{}
	websiteID := cfg.WebsiteID
	if cfg.ShareID != "" {
		var share struct {
			Token     string `json:"token"`
			WebsiteID string `json:"websiteId"`
		}
		endpoint := cfg.BaseURL + "/api/share/" + url.PathEscape(cfg.ShareID)
		if err := c.jsonRequest(ctx, http.MethodGet, endpoint, nil, nil, &share); err != nil {
			return nil, "", err
		}
		if share.Token == "" {
			return nil, "", errors.New("umami share response has no token")
		}
		headers["x-umami-share-token"] = share.Token
		headers["x-umami-share-context"] = cfg.ShareID
		if websiteID == "" {
			websiteID = share.WebsiteID
		}
	} else if cfg.APIToken != "" {
		headers["Authorization"] = "Bearer " + cfg.APIToken
	} else if cfg.Username != "" && cfg.Password != "" {
		var login struct {
			Token string `json:"token"`
		}
		body := map[string]string{"username": cfg.Username, "password": cfg.Password}
		if err := c.jsonRequest(ctx, http.MethodPost, cfg.BaseURL+"/api/auth/login", body, nil, &login); err != nil {
			return nil, "", err
		}
		if login.Token == "" {
			return nil, "", errors.New("umami login response has no token")
		}
		headers["Authorization"] = "Bearer " + login.Token
	} else {
		return nil, "", errors.New("umami credentials are not configured")
	}
	if websiteID == "" {
		return nil, "", errors.New("umami website_id is required")
	}
	return headers, websiteID, nil
}

func jsonNumberInt64(n json.Number) int64 {
	if n == "" {
		return 0
	}
	if v, err := n.Int64(); err == nil {
		return v
	}
	if f, err := n.Float64(); err == nil {
		return int64(f)
	}
	return 0
}

func umamiUnitForRange(rangeName string) string {
	if rangeName == "today" || rangeName == "24h" {
		return "hour"
	}
	return "day"
}

func (c *UmamiClient) fetchStats(ctx context.Context, cfg UmamiConfig, rangeName string) (UmamiStats, string, error) {
	headers, websiteID, err := c.resolveAuthHeaders(ctx, cfg)
	if err != nil {
		return UmamiStats{}, "", err
	}
	startAt, endAt := umamiWindow(rangeName, time.Now())
	query := url.Values{}
	query.Set("startAt", strconv.FormatInt(startAt, 10))
	query.Set("endAt", strconv.FormatInt(endAt, 10))
	endpoint := fmt.Sprintf("%s/api/websites/%s/stats?%s", cfg.BaseURL, url.PathEscape(websiteID), query.Encode())
	var raw struct {
		Pageviews json.Number `json:"pageviews"`
		Visitors  json.Number `json:"visitors"`
		Visits    json.Number `json:"visits"`
		Bounces   json.Number `json:"bounces"`
		TotalTime json.Number `json:"totaltime"`
	}
	if err := c.jsonRequest(ctx, http.MethodGet, endpoint, nil, headers, &raw); err != nil {
		return UmamiStats{}, websiteID, err
	}
	return UmamiStats{
		Pageviews: jsonNumberInt64(raw.Pageviews),
		Visitors:  jsonNumberInt64(raw.Visitors),
		Visits:    jsonNumberInt64(raw.Visits),
		Bounces:   jsonNumberInt64(raw.Bounces),
		TotalTime: jsonNumberInt64(raw.TotalTime),
	}, websiteID, nil
}

func (c *UmamiClient) fetchPageviews(ctx context.Context, cfg UmamiConfig, rangeName string) ([]UmamiPoint, error) {
	headers, websiteID, err := c.resolveAuthHeaders(ctx, cfg)
	if err != nil {
		return nil, err
	}
	startAt, endAt := umamiWindow(rangeName, time.Now())
	query := url.Values{}
	query.Set("startAt", strconv.FormatInt(startAt, 10))
	query.Set("endAt", strconv.FormatInt(endAt, 10))
	query.Set("unit", umamiUnitForRange(rangeName))
	query.Set("timezone", "Asia/Shanghai")
	endpoint := fmt.Sprintf("%s/api/websites/%s/pageviews?%s", cfg.BaseURL, url.PathEscape(websiteID), query.Encode())
	var raw struct {
		Pageviews []struct {
			X string      `json:"x"`
			Y json.Number `json:"y"`
		} `json:"pageviews"`
		Sessions []struct {
			X string      `json:"x"`
			Y json.Number `json:"y"`
		} `json:"sessions"`
	}
	if err := c.jsonRequest(ctx, http.MethodGet, endpoint, nil, headers, &raw); err != nil {
		return nil, err
	}
	merged := map[string]*UmamiPoint{}
	for _, row := range raw.Pageviews {
		x := strings.TrimSpace(row.X)
		if x == "" {
			continue
		}
		pt := merged[x]
		if pt == nil {
			pt = &UmamiPoint{X: x}
			merged[x] = pt
		}
		pt.Pageviews += jsonNumberInt64(row.Y)
	}
	for _, row := range raw.Sessions {
		x := strings.TrimSpace(row.X)
		if x == "" {
			continue
		}
		pt := merged[x]
		if pt == nil {
			pt = &UmamiPoint{X: x}
			merged[x] = pt
		}
		pt.Visitors += jsonNumberInt64(row.Y)
	}
	out := make([]UmamiPoint, 0, len(merged))
	for _, pt := range merged {
		out = append(out, *pt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].X < out[j].X })
	return out, nil
}

func (c *UmamiClient) FetchOverview(ctx context.Context, cfg UmamiConfig, siteSelector string, rangeName string, limit int, force bool) (UmamiOverview, error) {
	cfg = normalizeUmami(cfg)
	if cfg.BaseURL == "" {
		return UmamiOverview{}, errors.New("umami base_url is not configured")
	}
	if rangeName != "today" && rangeName != "24h" && rangeName != "7d" && rangeName != "30d" {
		rangeName = "7d"
	}
	if limit < 1 || limit > 200 {
		limit = 50
	}
	sel := strings.TrimSpace(siteSelector)
	if sel == "" {
		sel = "all"
	}
	cacheKey := cfg.BaseURL + "|" + sel + "|" + rangeName + "|" + strconv.Itoa(limit) + "|" + strconv.Itoa(len(cfg.Sites))
	if !force {
		c.mu.Lock()
		if cached, ok := c.overviewCache[cacheKey]; ok && time.Since(cached.at) < 30*time.Second {
			c.mu.Unlock()
			return cached.result, nil
		}
		c.mu.Unlock()
	}

	sites := cfg.Sites
	if len(sites) == 0 && (cfg.WebsiteID != "" || cfg.ShareID != "") {
		sites = []UmamiSite{{Name: "默认站点", WebsiteID: cfg.WebsiteID, ShareID: cfg.ShareID}}
	}
	if len(sites) == 0 {
		return UmamiOverview{}, errors.New("no umami site configured")
	}

	matched := make([]UmamiSite, 0, len(sites))
	if sel == "all" {
		matched = append(matched, sites...)
	} else {
		for _, s := range sites {
			if s.WebsiteID == sel || s.ShareID == sel || s.Name == sel {
				matched = append(matched, s)
				break
			}
		}
		if len(matched) == 0 {
			return UmamiOverview{}, errors.New("umami site not found")
		}
	}

	type siteOut struct {
		stats  UmamiSiteStats
		points []UmamiPoint
		err    error
	}
	results := make([]siteOut, len(sites))
	var wg sync.WaitGroup
	selectedSet := map[string]bool{}
	for _, s := range matched {
		key := s.WebsiteID
		if key == "" {
			key = s.ShareID
		}
		selectedSet[key] = true
	}
	for i, s := range sites {
		wg.Add(1)
		go func(idx int, site UmamiSite) {
			defer wg.Done()
			sub := cfg
			sub.WebsiteID = site.WebsiteID
			sub.ShareID = site.ShareID
			sub.Sites = nil
			st, wid, err := c.fetchStats(ctx, sub, rangeName)
			row := UmamiSiteStats{
				Name:      site.Name,
				WebsiteID: wid,
				Pageviews: st.Pageviews,
				Visitors:  st.Visitors,
				Visits:    st.Visits,
				Bounces:   st.Bounces,
				TotalTime: st.TotalTime,
			}
			if row.WebsiteID == "" {
				row.WebsiteID = site.WebsiteID
			}
			if row.Name == "" {
				row.Name = row.WebsiteID
			}
			var pts []UmamiPoint
			if err != nil {
				row.Error = err.Error()
			} else {
				selKey := site.WebsiteID
				if selKey == "" {
					selKey = site.ShareID
				}
				if selectedSet[selKey] {
					if pv, pvErr := c.fetchPageviews(ctx, sub, rangeName); pvErr == nil {
						pts = pv
					}
				}
			}
			results[idx] = siteOut{stats: row, points: pts, err: err}
		}(i, s)
	}
	wg.Wait()

	siteRows := make([]UmamiSiteStats, 0, len(sites))
	totals := UmamiStats{}
	seriesMap := map[string]*UmamiPoint{}
	succeeded := 0
	var lastErr error
	for i, r := range results {
		siteRows = append(siteRows, r.stats)
		selKey := sites[i].WebsiteID
		if selKey == "" {
			selKey = sites[i].ShareID
		}
		if r.err != nil {
			lastErr = r.err
			continue
		}
		if selectedSet[selKey] {
			succeeded++
			totals.Pageviews += r.stats.Pageviews
			totals.Visitors += r.stats.Visitors
			totals.Visits += r.stats.Visits
			totals.Bounces += r.stats.Bounces
			totals.TotalTime += r.stats.TotalTime
			for _, p := range r.points {
				acc := seriesMap[p.X]
				if acc == nil {
					acc = &UmamiPoint{X: p.X}
					seriesMap[p.X] = acc
				}
				acc.Pageviews += p.Pageviews
				acc.Visitors += p.Visitors
			}
		}
	}
	if succeeded == 0 {
		if lastErr != nil {
			return UmamiOverview{}, lastErr
		}
		return UmamiOverview{}, errors.New("no umami site responded")
	}

	sort.Slice(siteRows, func(i, j int) bool {
		if siteRows[i].Pageviews != siteRows[j].Pageviews {
			return siteRows[i].Pageviews > siteRows[j].Pageviews
		}
		if siteRows[i].Visitors != siteRows[j].Visitors {
			return siteRows[i].Visitors > siteRows[j].Visitors
		}
		return siteRows[i].Name < siteRows[j].Name
	})

	series := make([]UmamiPoint, 0, len(seriesMap))
	for _, pt := range seriesMap {
		series = append(series, *pt)
	}
	sort.Slice(series, func(i, j int) bool { return series[i].X < series[j].X })

	refRes, refErr := c.FetchReferersForSite(ctx, cfg, sel, rangeName, limit, force)
	referers := []UmamiItem{}
	if refErr == nil {
		referers = refRes.Items
	}

	overview := UmamiOverview{
		Range:    rangeName,
		Site:     sel,
		Unit:     umamiUnitForRange(rangeName),
		Totals:   totals,
		Sites:    siteRows,
		Series:   series,
		Referers: referers,
	}
	c.mu.Lock()
	c.overviewCache[cacheKey] = umamiOverviewCache{at: time.Now(), result: overview}
	c.mu.Unlock()
	return overview, nil
}

func (c *UmamiClient) FetchReferers(ctx context.Context, cfg UmamiConfig, rangeName string, limit int, force bool) (UmamiResult, error) {
	cfg = normalizeUmami(cfg)
	if cfg.BaseURL == "" {
		return UmamiResult{}, errors.New("umami base_url is not configured")
	}
	if rangeName != "today" && rangeName != "24h" && rangeName != "7d" && rangeName != "30d" {
		rangeName = "7d"
	}
	if limit < 1 || limit > 200 {
		limit = 50
	}
	key := cfg.BaseURL + "|" + cfg.WebsiteID + "|" + cfg.ShareID + "|" + rangeName + "|" + strconv.Itoa(limit)
	if !force {
		c.mu.Lock()
		if cached, ok := c.cache[key]; ok && time.Since(cached.at) < 30*time.Second {
			c.mu.Unlock()
			return cached.result, nil
		}
		c.mu.Unlock()
	}

	headers, websiteID, err := c.resolveAuthHeaders(ctx, cfg)
	if err != nil {
		return UmamiResult{}, err
	}

	startAt, endAt := umamiWindow(rangeName, time.Now())
	query := url.Values{}
	query.Set("startAt", strconv.FormatInt(startAt, 10))
	query.Set("endAt", strconv.FormatInt(endAt, 10))
	query.Set("type", "referrer")
	query.Set("limit", strconv.Itoa(limit))
	endpoint := fmt.Sprintf(
		"%s/api/websites/%s/metrics?%s",
		cfg.BaseURL,
		url.PathEscape(websiteID),
		query.Encode(),
	)
	var rows []struct {
		X string      `json:"x"`
		Y json.Number `json:"y"`
	}
	if err := c.jsonRequest(ctx, http.MethodGet, endpoint, nil, headers, &rows); err != nil {
		return UmamiResult{}, err
	}
	items := make([]UmamiItem, 0, len(rows))
	for _, row := range rows {
		referer := strings.TrimSpace(row.X)
		if referer == "" {
			continue
		}
		count, _ := row.Y.Int64()
		items = append(items, UmamiItem{Referer: referer, Count: count})
	}
	result := UmamiResult{Items: items, Range: rangeName, Website: websiteID}
	c.mu.Lock()
	c.cache[key] = umamiCache{at: time.Now(), result: result}
	c.mu.Unlock()
	return result, nil
}

func (c *UmamiClient) jsonRequest(ctx context.Context, method, endpoint string, body any, headers map[string]string, out any) error {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "review-guard/1.0")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("umami HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder.Decode(out)
}
