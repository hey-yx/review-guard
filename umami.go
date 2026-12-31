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

type UmamiClient struct {
	http  *http.Client
	mu    sync.Mutex
	cache map[string]umamiCache
}

type umamiCache struct {
	at     time.Time
	result UmamiResult
}

func NewUmamiClient() *UmamiClient {
	return &UmamiClient{
		http:  &http.Client{Timeout: 10 * time.Second},
		cache: map[string]umamiCache{},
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

	headers := map[string]string{}
	websiteID := cfg.WebsiteID
	if cfg.ShareID != "" {
		var share struct {
			Token     string `json:"token"`
			WebsiteID string `json:"websiteId"`
		}
		endpoint := cfg.BaseURL + "/api/share/" + url.PathEscape(cfg.ShareID)
		if err := c.jsonRequest(ctx, http.MethodGet, endpoint, nil, nil, &share); err != nil {
			return UmamiResult{}, err
		}
		if share.Token == "" {
			return UmamiResult{}, errors.New("umami share response has no token")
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
			return UmamiResult{}, err
		}
		if login.Token == "" {
			return UmamiResult{}, errors.New("umami login response has no token")
		}
		headers["Authorization"] = "Bearer " + login.Token
	} else {
		return UmamiResult{}, errors.New("umami credentials are not configured")
	}
	if websiteID == "" {
		return UmamiResult{}, errors.New("umami website_id is required")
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
