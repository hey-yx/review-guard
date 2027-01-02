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

var (
	ErrInviteNotFound = errors.New("invite not found")
	ErrAppNotFound    = errors.New("app not found")
	ErrAppProtected   = errors.New("default app cannot be deleted")
)

type Store struct {
	mu    sync.RWMutex
	path  string
	state State
}

func defaultApp(now time.Time) App {
	return App{
		ID:        DefaultAppID,
		Name:      "默认应用",
		CreatedAt: now,
		UpdatedAt: now,
	}
}

func defaultState() State {
	now := time.Now().UTC()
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
		Apps: map[string]App{
			DefaultAppID: defaultApp(now),
		},
		Invites:     map[string]Invite{},
		Sessions:    map[string]BrowserSession{},
		DeviceLocks: map[string]DeviceLock{},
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
	now := time.Now().UTC()
	if store.state.Apps == nil {
		store.state.Apps = map[string]App{}
	}
	if _, ok := store.state.Apps[DefaultAppID]; !ok {
		store.state.Apps[DefaultAppID] = defaultApp(now)
	}
	// Normalize apps and migrate keys if needed
	normalizedApps := make(map[string]App, len(store.state.Apps))
	for rawID, app := range store.state.Apps {
		id := normalizeAppID(rawID)
		if app.ID != "" {
			id = normalizeAppID(app.ID)
		}
		app.ID = id
		if strings.TrimSpace(app.Name) == "" {
			if id == DefaultAppID {
				app.Name = "默认应用"
			} else {
				app.Name = id
			}
		}
		app.BaseURL = strings.TrimRight(strings.TrimSpace(app.BaseURL), "/")
		app.UmamiSite = strings.TrimSpace(app.UmamiSite)
		app.ArtifactURLTemplate = strings.TrimSpace(app.ArtifactURLTemplate)
		app.WebhookURL = strings.TrimSpace(app.WebhookURL)
		app.WebhookSecret = strings.TrimSpace(app.WebhookSecret)
		app.Fields = normalizeAppFields(app.Fields)
		app.Policy = normalizePolicyOverride(app.Policy)
		normalizedApps[id] = app
	}
	store.state.Apps = normalizedApps

	if store.state.Invites == nil {
		store.state.Invites = map[string]Invite{}
	} else {
		migrated := make(map[string]Invite, len(store.state.Invites))
		for rawKey, inv := range store.state.Invites {
			appID := normalizeAppID(inv.AppID)
			code := normalizeCode(inv.Code)
			if inv.AppID == "" && strings.Contains(rawKey, ":") {
				parts := strings.SplitN(rawKey, ":", 2)
				appID = normalizeAppID(parts[0])
				if code == "" {
					code = normalizeCode(parts[1])
				}
			}
			if code == "" {
				code = normalizeCode(rawKey)
			}
			if code == "" {
				continue
			}
			inv.AppID = appID
			inv.Code = code
			inv.Params = normalizeParams(inv.Params)
			if _, ok := store.state.Apps[appID]; !ok {
				store.state.Apps[appID] = App{
					ID:        appID,
					Name:      appID,
					CreatedAt: now,
					UpdatedAt: now,
				}
			}
			migrated[inviteKey(appID, code)] = inv
		}
		store.state.Invites = migrated
	}

	if store.state.Sessions == nil {
		store.state.Sessions = map[string]BrowserSession{}
	} else {
		for key, sess := range store.state.Sessions {
			if sess.AppID == "" {
				sess.AppID = DefaultAppID
				store.state.Sessions[key] = sess
			}
		}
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
	store.state.Settings.BlockedRefererNotes = normalizeNotes(store.state.Settings.BlockedRefererNotes)
	if store.state.Sessions == nil {
		store.state.Sessions = map[string]BrowserSession{}
	}
	if store.state.DeviceLocks == nil {
		store.state.DeviceLocks = map[string]DeviceLock{}
	}
	return store, nil
}

func normalizeAppID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return DefaultAppID
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return DefaultAppID
	}
	return out
}

func inviteKey(appID, code string) string {
	return normalizeAppID(appID) + ":" + normalizeCode(code)
}

func normalizeCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

func normalizeParams(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" {
			continue
		}
		out[key] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneParams(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = v
	}
	return out
}

func normalizePolicyOverride(p *PolicyOverride) *PolicyOverride {
	if p == nil {
		return nil
	}
	out := &PolicyOverride{
		InviteDefaultReview: p.InviteDefaultReview,
		StickyReview:        p.StickyReview,
		ClosedCookieEnabled: p.ClosedCookieEnabled,
		DynamicLinks:        p.DynamicLinks,
		FailClosedRegion:    p.FailClosedRegion,
	}
	if p.ReviewTTLHours != nil && *p.ReviewTTLHours > 0 {
		v := *p.ReviewTTLHours
		out.ReviewTTLHours = &v
	}
	if p.ClosedCookieDays != nil && *p.ClosedCookieDays > 0 {
		v := min(*p.ClosedCookieDays, 400)
		out.ClosedCookieDays = &v
	}
	if p.BlockCookieTTLHours != nil && *p.BlockCookieTTLHours > 0 {
		v := *p.BlockCookieTTLHours
		out.BlockCookieTTLHours = &v
	}
	if p.DynamicLinkTTLHours != nil && *p.DynamicLinkTTLHours > 0 {
		v := *p.DynamicLinkTTLHours
		out.DynamicLinkTTLHours = &v
	}
	if p.BlockedRegions != nil {
		list := normalizeList(*p.BlockedRegions)
		out.BlockedRegions = &list
	}
	if p.BlockedReferers != nil {
		list := parseReferers(*p.BlockedReferers)
		out.BlockedReferers = &list
	}
	if out.InviteDefaultReview == nil &&
		out.StickyReview == nil &&
		out.ReviewTTLHours == nil &&
		out.ClosedCookieEnabled == nil &&
		out.ClosedCookieDays == nil &&
		out.BlockCookieTTLHours == nil &&
		out.DynamicLinks == nil &&
		out.DynamicLinkTTLHours == nil &&
		out.BlockedRegions == nil &&
		out.BlockedReferers == nil &&
		out.FailClosedRegion == nil {
		return nil
	}
	return out
}

func EffectiveSettings(base Settings, override *PolicyOverride) Settings {
	out := base
	out.BlockedRegions = append([]string{}, base.BlockedRegions...)
	out.BlockedReferers = append([]string{}, base.BlockedReferers...)
	if override == nil {
		return out
	}
	if override.InviteDefaultReview != nil {
		out.InviteDefaultReview = *override.InviteDefaultReview
	}
	if override.StickyReview != nil {
		out.StickyReview = *override.StickyReview
	}
	if override.ReviewTTLHours != nil && *override.ReviewTTLHours > 0 {
		out.ReviewTTLHours = *override.ReviewTTLHours
	}
	if override.ClosedCookieEnabled != nil {
		out.ClosedCookieEnabled = *override.ClosedCookieEnabled
	}
	if override.ClosedCookieDays != nil && *override.ClosedCookieDays > 0 {
		out.ClosedCookieDays = min(*override.ClosedCookieDays, 400)
	}
	if override.BlockCookieTTLHours != nil && *override.BlockCookieTTLHours > 0 {
		out.BlockCookieTTLHours = *override.BlockCookieTTLHours
	}
	if override.DynamicLinks != nil {
		out.DynamicLinks = *override.DynamicLinks
	}
	if override.DynamicLinkTTLHours != nil && *override.DynamicLinkTTLHours > 0 {
		out.DynamicLinkTTLHours = *override.DynamicLinkTTLHours
	}
	if override.BlockedRegions != nil {
		out.BlockedRegions = normalizeList(*override.BlockedRegions)
	}
	if override.BlockedReferers != nil {
		out.BlockedReferers = parseReferers(*override.BlockedReferers)
	}
	if override.FailClosedRegion != nil {
		out.FailClosedRegion = *override.FailClosedRegion
	}
	return out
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

func (s *Store) App(id string) (App, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.state.Apps[normalizeAppID(id)]
	return app, ok
}

func (s *Store) EffectiveSettingsForApp(id string) Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.state.Apps[normalizeAppID(id)]
	if !ok {
		return EffectiveSettings(s.state.Settings, nil)
	}
	return EffectiveSettings(s.state.Settings, app.Policy)
}

func normalizeLinkParam(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Store) SaveApp(id, name, umamiSite string) (App, error) {
	return s.SaveAppFull(id, name, "", "", umamiSite)
}

func (s *Store) SaveAppWithBaseURL(id, name, baseURL, umamiSite string) (App, error) {
	return s.SaveAppFull(id, name, baseURL, "", umamiSite)
}

func (s *Store) SaveAppFull(id, name, baseURL, linkParam, umamiSite string) (App, error) {
	appID := normalizeAppID(id)
	if strings.TrimSpace(id) == "" {
		return App{}, errors.New("app id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	app, exists := s.state.Apps[appID]
	if !exists {
		app = App{ID: appID, CreatedAt: now}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		if appID == DefaultAppID {
			name = "默认应用"
		} else {
			name = appID
		}
	}
	app.Name = name
	app.BaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	app.LinkParam = normalizeLinkParam(linkParam)
	app.UmamiSite = strings.TrimSpace(umamiSite)
	app.UpdatedAt = now
	s.state.Apps[appID] = app
	return app, s.saveLocked()
}

func normalizeAppType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "web", "website", "site", "h5":
		return AppTypeWeb
	case "app", "android", "ios", "mobile", "client":
		return AppTypeApp
	default:
		return ""
	}
}

func effectiveAppType(app App) string {
	if t := normalizeAppType(app.Type); t != "" {
		return t
	}
	if strings.TrimSpace(app.ArtifactURLTemplate) != "" {
		return AppTypeApp
	}
	switch normalizeAppID(app.ID) {
	case "starisle", "xinyuan":
		return AppTypeApp
	default:
		return AppTypeWeb
	}
}

func (s *Store) UpdateAppType(id, appType string) (App, error) {
	appID := normalizeAppID(id)
	norm := normalizeAppType(appType)
	if norm == "" {
		return App{}, errors.New("app type must be web or app")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.state.Apps[appID]
	if !ok {
		return App{}, ErrAppNotFound
	}
	app.Type = norm
	app.UpdatedAt = time.Now().UTC()
	s.state.Apps[appID] = app
	return app, s.saveLocked()
}

func (s *Store) UpdateAppIntegrations(id, artifactURLTemplate, webhookURL, webhookSecret string, secretProvided bool) (App, error) {
	appID := normalizeAppID(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.state.Apps[appID]
	if !ok {
		return App{}, ErrAppNotFound
	}
	app.ArtifactURLTemplate = strings.TrimSpace(artifactURLTemplate)
	app.WebhookURL = strings.TrimSpace(webhookURL)
	if secretProvided {
		app.WebhookSecret = strings.TrimSpace(webhookSecret)
	}
	app.UpdatedAt = time.Now().UTC()
	s.state.Apps[appID] = app
	return app, s.saveLocked()
}

func (s *Store) UpdateAppPolicy(id string, policy *PolicyOverride) (App, error) {
	appID := normalizeAppID(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.state.Apps[appID]
	if !ok {
		return App{}, ErrAppNotFound
	}
	app.Policy = normalizePolicyOverride(policy)
	app.UpdatedAt = time.Now().UTC()
	s.state.Apps[appID] = app
	return app, s.saveLocked()
}

func normalizeAppFields(raw []AppField) []AppField {
	if len(raw) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]AppField, 0, len(raw))
	for _, f := range raw {
		key := strings.TrimSpace(f.Key)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		ft := strings.ToLower(strings.TrimSpace(f.Type))
		switch ft {
		case FieldNumber, FieldBool, FieldString:
		default:
			ft = FieldString
		}
		op := strings.TrimSpace(f.Op)
		switch ft {
		case FieldNumber:
			switch op {
			case ">=", ">", "<=", "<", "==", "!=":
			default:
				op = ""
			}
		case FieldBool:
			if op != "==" {
				op = ""
			}
		default:
			switch op {
			case "==", "!=", "contains":
			default:
				op = ""
			}
		}
		out = append(out, AppField{
			Key:     key,
			Label:   strings.TrimSpace(f.Label),
			Type:    ft,
			Op:      op,
			Default: strings.TrimSpace(f.Default),
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Store) UpdateAppFields(id string, fields []AppField) (App, error) {
	appID := normalizeAppID(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.state.Apps[appID]
	if !ok {
		return App{}, ErrAppNotFound
	}
	app.Fields = normalizeAppFields(fields)
	app.UpdatedAt = time.Now().UTC()
	s.state.Apps[appID] = app
	return app, s.saveLocked()
}

func (s *Store) DeleteApp(id string) error {
	appID := normalizeAppID(id)
	if appID == DefaultAppID {
		return ErrAppProtected
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Apps[appID]; !ok {
		return ErrAppNotFound
	}
	delete(s.state.Apps, appID)
	for k, inv := range s.state.Invites {
		if normalizeAppID(inv.AppID) == appID {
			delete(s.state.Invites, k)
		}
	}
	return s.saveLocked()
}

func (s *Store) Invite(code string) (Invite, bool) {
	return s.InviteInApp(DefaultAppID, code)
}

func (s *Store) InviteInApp(appID, code string) (Invite, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	invite, ok := s.state.Invites[inviteKey(appID, code)]
	return invite, ok
}

func (s *Store) SaveInvite(code string, enabled, live bool) (Invite, error) {
	return s.SaveInviteInApp(DefaultAppID, code, enabled, live, nil, nil)
}

func (s *Store) SaveInviteWithNote(code string, enabled, live bool, note *string) (Invite, error) {
	return s.SaveInviteInApp(DefaultAppID, code, enabled, live, note, nil)
}

func (s *Store) SaveInviteInApp(appID, code string, enabled, live bool, note *string, params *map[string]string) (Invite, error) {
	appID = normalizeAppID(appID)
	code = normalizeCode(code)
	if code == "" {
		return Invite{}, errors.New("invite code is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Apps[appID]; !ok {
		return Invite{}, ErrAppNotFound
	}
	now := time.Now().UTC()
	key := inviteKey(appID, code)
	invite, exists := s.state.Invites[key]
	if !exists {
		invite = Invite{AppID: appID, Code: code, CreatedAt: now}
	}
	invite.AppID = appID
	invite.Code = code
	invite.Enabled = enabled
	invite.Live = live
	if note != nil {
		invite.Note = strings.TrimSpace(*note)
	}
	if params != nil {
		invite.Params = normalizeParams(*params)
	}
	invite.UpdatedAt = now
	s.state.Invites[key] = invite
	return invite, s.saveLocked()
}

func (s *Store) DeleteInvite(code string) error {
	return s.DeleteInviteInApp(DefaultAppID, code)
}

func (s *Store) DeleteInviteInApp(appID, code string) error {
	key := inviteKey(appID, code)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Invites[key]; !ok {
		return ErrInviteNotFound
	}
	delete(s.state.Invites, key)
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

const maxDeviceLocks = 5000

func deviceLockKey(appID, deviceID string) string {
	return normalizeAppID(appID) + ":" + strings.TrimSpace(deviceID)
}

func (s *Store) GetDeviceLock(appID, deviceID string, recordHit bool) (DeviceLock, bool) {
	dev := strings.TrimSpace(deviceID)
	if dev == "" {
		return DeviceLock{}, false
	}
	key := deviceLockKey(appID, dev)
	if !recordHit {
		s.mu.RLock()
		lock, ok := s.state.DeviceLocks[key]
		s.mu.RUnlock()
		return lock, ok
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, ok := s.state.DeviceLocks[key]
	if !ok {
		return DeviceLock{}, false
	}
	now := time.Now().UTC()
	shouldPersist := now.Sub(lock.LastSeenAt) >= 30*time.Second
	lock.HitCount++
	lock.LastSeenAt = now
	s.state.DeviceLocks[key] = lock
	if shouldPersist {
		_ = s.saveLocked()
	}
	return lock, true
}

func (s *Store) RecordDeviceLock(appID, deviceID, inviteCode, reason, clientIP string) (DeviceLock, error) {
	dev := strings.TrimSpace(deviceID)
	if dev == "" {
		return DeviceLock{}, nil
	}
	if len(dev) > 128 {
		dev = dev[:128]
	}
	app := normalizeAppID(appID)
	key := deviceLockKey(app, dev)
	now := time.Now().UTC()
	inv := normalizeCode(inviteCode)
	rsn := strings.TrimSpace(reason)
	if rsn == "" {
		rsn = "closed_link"
	}
	ip := strings.TrimSpace(clientIP)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.DeviceLocks == nil {
		s.state.DeviceLocks = map[string]DeviceLock{}
	}
	lock, exists := s.state.DeviceLocks[key]
	if exists {
		lock.HitCount++
		lock.LastSeenAt = now
		if lock.InviteCode == "" && inv != "" {
			lock.InviteCode = inv
		}
		if lock.Reason == "" {
			lock.Reason = rsn
		}
		if ip != "" {
			lock.ClientIP = ip
		}
	} else {
		// 容量上限保护：避免异常流量无限膨胀 state.json
		if len(s.state.DeviceLocks) >= maxDeviceLocks {
			var oldestKey string
			var oldestTime time.Time
			for k, item := range s.state.DeviceLocks {
				if oldestKey == "" || item.LastSeenAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = item.LastSeenAt
				}
			}
			if oldestKey != "" {
				delete(s.state.DeviceLocks, oldestKey)
			}
		}
		lock = DeviceLock{
			AppID:       app,
			DeviceID:    dev,
			InviteCode:  inv,
			Reason:      rsn,
			ClientIP:    ip,
			HitCount:    1,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
	}
	s.state.DeviceLocks[key] = lock
	return lock, s.saveLocked()
}

func (s *Store) UnlockDeviceLock(appID, deviceID string) (bool, error) {
	dev := strings.TrimSpace(deviceID)
	if dev == "" {
		return false, nil
	}
	key := deviceLockKey(appID, dev)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.DeviceLocks[key]; !ok {
		return false, nil
	}
	delete(s.state.DeviceLocks, key)
	return true, s.saveLocked()
}

func (s *Store) ListDeviceLocks(appID string) []DeviceLock {
	filter := strings.TrimSpace(appID)
	if filter != "" {
		filter = normalizeAppID(filter)
	}
	s.mu.RLock()
	out := make([]DeviceLock, 0, len(s.state.DeviceLocks))
	for _, lock := range s.state.DeviceLocks {
		if filter != "" && normalizeAppID(lock.AppID) != filter {
			continue
		}
		out = append(out, lock)
	}
	s.mu.RUnlock()
	// 按最近命中时间倒序（插入排序避免额外包依赖，n<=5000 且通常很小）
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 && out[j].LastSeenAt.Before(cur.LastSeenAt) {
			out[j+1] = out[j]
			j--
		}
		out[j+1] = cur
	}
	return out
}

type SettingsUpdate struct {
	InviteDefaultReview *bool              `json:"invite_default_review"`
	StickyReview        *bool              `json:"sticky_review"`
	ReviewTTLHours      *int               `json:"review_ttl_hours"`
	ClosedCookieEnabled *bool              `json:"closed_cookie_enabled"`
	ClosedCookieDays    *int               `json:"closed_cookie_days"`
	BlockCookieTTLHours *int               `json:"block_cookie_ttl_hours"`
	DynamicLinks        *bool              `json:"dynamic_links"`
	DynamicLinkTTLHours *int               `json:"dynamic_link_ttl_hours"`
	BlockedRegions      *[]string          `json:"blocked_regions"`
	BlockedReferers     *[]string          `json:"blocked_referers"`
	BlockedRefererNotes *map[string]string `json:"blocked_referer_notes"`
	FailClosedRegion    *bool              `json:"fail_closed_region"`
	AmapIPAPIKey        *string            `json:"amap_ip_api_key"`
	TencentIPAPIKey     *string            `json:"tencent_ip_api_key"`
	Umami               *UmamiConfig       `json:"umami"`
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
	if update.BlockedRefererNotes != nil {
		s.state.Settings.BlockedRefererNotes = normalizeNotes(*update.BlockedRefererNotes)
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
	return s.AddBlockedRefererForApp(DefaultAppID, rule)
}

func (s *Store) AddBlockedRefererForApp(appID, rule string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule = normalizeRefererRule(rule)
	if rule == "" {
		return nil, errors.New("referer rule is required")
	}
	id := normalizeAppID(appID)
	if id != DefaultAppID {
		if app, ok := s.state.Apps[id]; ok && app.Policy != nil && app.Policy.BlockedReferers != nil {
			values := append(append([]string{}, (*app.Policy.BlockedReferers)...), rule)
			cleaned := parseReferers(values)
			app.Policy.BlockedReferers = &cleaned
			app.UpdatedAt = time.Now().UTC()
			s.state.Apps[id] = app
			return cleaned, s.saveLocked()
		}
	}
	values := append(append([]string{}, s.state.Settings.BlockedReferers...), rule)
	s.state.Settings.BlockedReferers = parseReferers(values)
	return s.state.Settings.BlockedReferers, s.saveLocked()
}

func normalizeNotes(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]string, len(input))
	for k, v := range input {
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if key == "" || val == "" {
			continue
		}
		out[key] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeUmami(cfg UmamiConfig) UmamiConfig {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.APIToken = strings.TrimSpace(cfg.APIToken)
	cfg.APITokenSet = false
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.Password = strings.TrimSpace(cfg.Password)
	cfg.PasswordSet = false
	cfg.ClearAPIToken = false
	cfg.ClearPassword = false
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
