package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var ErrInviteNotFound = errors.New("invite not found")

type Store struct {
	mu    sync.RWMutex
	path  string
	state State
}

func defaultState() State {
	return State{
		Settings: Settings{
			InviteDefaultReview: true,
			StickyReview:        true,
			ReviewTTLHours:      24,
			ClosedCookieEnabled: true,
			ClosedCookieDays:    365,
			BlockCookieTTLHours: 24,
			DynamicLinks:        true,
			DynamicLinkTTLHours: 24,
			BlockedRegions:      []string{},
			BlockedReferers:     []string{},
			FailClosedRegion:    true,
		},
		Invites:  map[string]Invite{},
		Sessions: map[string]BrowserSession{},
	}
}

func NewStore(path string) (*Store, error) {
	store := &Store{path: path, state: defaultState()}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &store.state); err != nil {
		return nil, err
	}
	if store.state.Invites == nil {
		store.state.Invites = map[string]Invite{}
	}
	if store.state.Sessions == nil {
		store.state.Sessions = map[string]BrowserSession{}
	}
	if store.state.Settings.ReviewTTLHours <= 0 {
		store.state.Settings.ReviewTTLHours = 24
	}
	if store.state.Settings.ClosedCookieDays <= 0 {
		store.state.Settings.ClosedCookieDays = 365
	}
	if store.state.Settings.BlockCookieTTLHours <= 0 {
		store.state.Settings.BlockCookieTTLHours = 24
	}
	if store.state.Settings.DynamicLinkTTLHours <= 0 {
		store.state.Settings.DynamicLinkTTLHours = 24
	}
	store.state.Settings.BlockedRegions = normalizeList(store.state.Settings.BlockedRegions)
	store.state.Settings.BlockedReferers = parseReferers(store.state.Settings.BlockedReferers)
	return store, nil
}

func normalizeCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

func normalizeList(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, _ := json.Marshal(s.state)
	var out State
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *Store) Invite(code string) (Invite, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	invite, ok := s.state.Invites[normalizeCode(code)]
	return invite, ok
}

func (s *Store) SaveInvite(code string, enabled, live bool) (Invite, error) {
	return s.SaveInviteWithNote(code, enabled, live, nil)
}

func (s *Store) SaveInviteWithNote(code string, enabled, live bool, note *string) (Invite, error) {
	code = normalizeCode(code)
	if code == "" {
		return Invite{}, errors.New("invite code is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	invite, exists := s.state.Invites[code]
	if !exists {
		invite = Invite{Code: code, CreatedAt: now}
	}
	invite.Enabled = enabled
	invite.Live = live
	if note != nil {
		invite.Note = strings.TrimSpace(*note)
	}
	invite.UpdatedAt = now
	s.state.Invites[code] = invite
	return invite, s.saveLocked()
}

func (s *Store) DeleteInvite(code string) error {
	code = normalizeCode(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Invites[code]; !ok {
		return ErrInviteNotFound
	}
	delete(s.state.Invites, code)
	return s.saveLocked()
}

func (s *Store) Session(id string) (BrowserSession, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return BrowserSession{}, false
	}
	s.mu.RLock()
	session, ok := s.state.Sessions[id]
	s.mu.RUnlock()
	if !ok || !session.ExpiresAt.After(time.Now().UTC()) {
		return BrowserSession{}, false
	}
	return session, true
}

func (s *Store) SaveSession(id string, session BrowserSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for key, item := range s.state.Sessions {
		if !item.ExpiresAt.After(now) {
			delete(s.state.Sessions, key)
		}
	}
	if len(s.state.Sessions) >= 20000 {
		for key := range s.state.Sessions {
			delete(s.state.Sessions, key)
			if len(s.state.Sessions) < 10000 {
				break
			}
		}
	}
	s.state.Sessions[id] = session
	return s.saveLocked()
}

type SettingsUpdate struct {
	InviteDefaultReview *bool        `json:"invite_default_review"`
	StickyReview        *bool        `json:"sticky_review"`
	ReviewTTLHours      *int         `json:"review_ttl_hours"`
	ClosedCookieEnabled *bool        `json:"closed_cookie_enabled"`
	ClosedCookieDays    *int         `json:"closed_cookie_days"`
	BlockCookieTTLHours *int         `json:"block_cookie_ttl_hours"`
	DynamicLinks        *bool        `json:"dynamic_links"`
	DynamicLinkTTLHours *int         `json:"dynamic_link_ttl_hours"`
	BlockedRegions      *[]string    `json:"blocked_regions"`
	BlockedReferers     *[]string    `json:"blocked_referers"`
	FailClosedRegion    *bool        `json:"fail_closed_region"`
	AmapIPAPIKey        *string      `json:"amap_ip_api_key"`
	TencentIPAPIKey     *string      `json:"tencent_ip_api_key"`
	Umami               *UmamiConfig `json:"umami"`
}

func (s *Store) UpdateSettings(update SettingsUpdate) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if update.InviteDefaultReview != nil {
		s.state.Settings.InviteDefaultReview = *update.InviteDefaultReview
	}
	if update.StickyReview != nil {
		s.state.Settings.StickyReview = *update.StickyReview
	}
	if update.ReviewTTLHours != nil && *update.ReviewTTLHours > 0 {
		s.state.Settings.ReviewTTLHours = *update.ReviewTTLHours
	}
	if update.ClosedCookieEnabled != nil {
		s.state.Settings.ClosedCookieEnabled = *update.ClosedCookieEnabled
	}
	if update.ClosedCookieDays != nil && *update.ClosedCookieDays > 0 {
		s.state.Settings.ClosedCookieDays = min(*update.ClosedCookieDays, 400)
	}
	if update.BlockCookieTTLHours != nil && *update.BlockCookieTTLHours > 0 {
		s.state.Settings.BlockCookieTTLHours = *update.BlockCookieTTLHours
	}
	if update.DynamicLinks != nil {
		s.state.Settings.DynamicLinks = *update.DynamicLinks
	}
	if update.DynamicLinkTTLHours != nil && *update.DynamicLinkTTLHours > 0 {
		s.state.Settings.DynamicLinkTTLHours = *update.DynamicLinkTTLHours
	}
	if update.BlockedRegions != nil {
		s.state.Settings.BlockedRegions = normalizeList(*update.BlockedRegions)
	}
	if update.BlockedReferers != nil {
		s.state.Settings.BlockedReferers = parseReferers(*update.BlockedReferers)
	}
	if update.FailClosedRegion != nil {
		s.state.Settings.FailClosedRegion = *update.FailClosedRegion
	}
	if update.AmapIPAPIKey != nil {
		s.state.Settings.AmapIPAPIKey = strings.TrimSpace(*update.AmapIPAPIKey)
	}
	if update.TencentIPAPIKey != nil {
		s.state.Settings.TencentIPAPIKey = strings.TrimSpace(*update.TencentIPAPIKey)
	}
	if update.Umami != nil {
		s.state.Settings.Umami = normalizeUmami(*update.Umami)
	}
	return s.state.Settings, s.saveLocked()
}

func (s *Store) AddBlockedReferer(rule string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule = normalizeRefererRule(rule)
	if rule == "" {
		return nil, errors.New("referer rule is required")
	}
	values := append(append([]string{}, s.state.Settings.BlockedReferers...), rule)
	s.state.Settings.BlockedReferers = parseReferers(values)
	return s.state.Settings.BlockedReferers, s.saveLocked()
}

func normalizeUmami(cfg UmamiConfig) UmamiConfig {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.APIToken = strings.TrimSpace(cfg.APIToken)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.Password = strings.TrimSpace(cfg.Password)
	cfg.WebsiteID = strings.TrimSpace(cfg.WebsiteID)
	cfg.ShareID = strings.TrimSpace(cfg.ShareID)
	seen := map[string]bool{}
	cleanSites := make([]UmamiSite, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		wid := strings.TrimSpace(s.WebsiteID)
		sid := strings.TrimSpace(s.ShareID)
		name := strings.TrimSpace(s.Name)
		if wid == "" && sid == "" {
			continue
		}
		key := wid + "|" + sid
		if seen[key] {
			continue
		}
		seen[key] = true
		if name == "" {
			if wid != "" {
				name = wid
			} else {
				name = sid
			}
		}
		cleanSites = append(cleanSites, UmamiSite{
			Name:      name,
			WebsiteID: wid,
			ShareID:   sid,
		})
	}
	cfg.Sites = cleanSites
	if len(cfg.Sites) == 0 && (cfg.WebsiteID != "" || cfg.ShareID != "") {
		name := cfg.WebsiteID
		if name == "" {
			name = cfg.ShareID
		}
		cfg.Sites = []UmamiSite{{Name: name, WebsiteID: cfg.WebsiteID, ShareID: cfg.ShareID}}
	}
	if len(cfg.Sites) > 0 && cfg.WebsiteID == "" && cfg.ShareID == "" {
		cfg.WebsiteID = cfg.Sites[0].WebsiteID
		cfg.ShareID = cfg.Sites[0].ShareID
	}
	return cfg
}
