package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed web/tokens.css web/admin.html web/check.html web/favicon.svg web/favicon-32.png web/apple-touch-icon.png web/logo.png
var webFiles embed.FS

type Server struct {
	store      *Store
	gate       *Gate
	umami      *UmamiClient
	config     BootstrapConfig
	adminToken []byte
}

func NewServer(config BootstrapConfig, store *Store, gate *Gate) *Server {
	return &Server{
		store:      store,
		gate:       gate,
		umami:      NewUmamiClient(),
		config:     config,
		adminToken: []byte(config.AdminToken),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/decide", s.handleDecide)
	mux.HandleFunc("OPTIONS /v1/decide", s.handleOptions)
	mux.HandleFunc("GET /sdk.js", s.handleSDK)
	mux.HandleFunc("GET /assets/tokens.css", s.handleTokensCSS)
	mux.HandleFunc("GET /assets/favicon.svg", s.handleStaticAsset("web/favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /favicon.svg", s.handleStaticAsset("web/favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /favicon.ico", s.handleStaticAsset("web/favicon-32.png", "image/png"))
	mux.HandleFunc("GET /assets/logo.png", s.handleStaticAsset("web/logo.png", "image/png"))
	mux.HandleFunc("GET /assets/apple-touch-icon.png", s.handleStaticAsset("web/apple-touch-icon.png", "image/png"))
	mux.HandleFunc("GET /", s.handleCheck)
	mux.HandleFunc("GET /admin", s.handleAdmin)
	mux.HandleFunc("GET /admin/", s.handleAdmin)
	mux.HandleFunc("GET /api/admin/state", s.withAdmin(s.handleAdminState))
	mux.HandleFunc("PUT /api/admin/settings", s.withAdmin(s.handleAdminSettings))
	mux.HandleFunc("POST /api/admin/apps", s.withAdmin(s.handleSaveApp))
	mux.HandleFunc("PUT /api/admin/apps/fields", s.withAdmin(s.handleAppFields))
	mux.HandleFunc("PUT /api/admin/apps/policy", s.withAdmin(s.handleAppPolicy))
	mux.HandleFunc("DELETE /api/admin/apps", s.withAdmin(s.handleDeleteApp))
	mux.HandleFunc("POST /api/admin/invites", s.withAdmin(s.handleSaveInvite))
	mux.HandleFunc("POST /api/admin/invites/rebuild", s.withAdmin(s.handleRebuildInvites))
	mux.HandleFunc("DELETE /api/admin/invites", s.withAdmin(s.handleDeleteInvite))
	mux.HandleFunc("GET /api/admin/umami/referers", s.withAdmin(s.handleUmamiReferers))
	mux.HandleFunc("GET /api/admin/umami/overview", s.withAdmin(s.handleUmamiOverview))
	mux.HandleFunc("POST /api/admin/referers/block", s.withAdmin(s.handleBlockReferer))
	mux.HandleFunc("GET /api/admin/device-locks", s.withAdmin(s.handleListDeviceLocks))
	mux.HandleFunc("POST /api/admin/device-locks/unlock", s.withAdmin(s.handleUnlockDeviceLock))
	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		writer.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(writer, request)
	})
}

func (s *Server) handleHealth(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOptions(writer http.ResponseWriter, request *http.Request) {
	s.applyCORS(writer, request)
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDecide(writer http.ResponseWriter, request *http.Request) {
	s.applyCORS(writer, request)
	q := request.URL.Query()
	appID := q.Get("app")
	if appID == "" {
		appID = q.Get("a")
	}
	inviteCode := q.Get("invite")
	if inviteCode == "" {
		if appCfg, ok := s.store.App(appID); ok && appCfg.LinkParam != "" {
			inviteCode = q.Get(appCfg.LinkParam)
		}
	}
	if inviteCode == "" {
		for _, k := range []string{"i", "c", "ch"} {
			if v := q.Get(k); v != "" {
				inviteCode = v
				break
			}
		}
	}
	extraReferer := strings.TrimSpace(request.URL.Query().Get("ref"))
	deviceID := strings.TrimSpace(q.Get("deviceId"))
	if deviceID == "" {
		deviceID = strings.TrimSpace(q.Get("device_id"))
	}
	if deviceID == "" {
		deviceID = strings.TrimSpace(q.Get("androidId"))
	}
	if len(deviceID) > 128 {
		deviceID = deviceID[:128]
	}
	localLockedRaw := strings.ToLower(strings.TrimSpace(q.Get("localLocked")))
	localLocked := localLockedRaw == "1" || localLockedRaw == "true" || localLockedRaw == "yes"
	clientIP := s.clientIP(request)
	normApp := normalizeAppID(appID)
	appCfg, _ := s.store.App(normApp)
	if appCfg.ID == "" {
		appCfg.ID = normApp
	}
	isAppClient := effectiveAppType(appCfg) == AppTypeApp
	if isAppClient && deviceID != "" {
		locked := false
		if localLocked {
			_, _ = s.store.RecordDeviceLock(normApp, deviceID, inviteCode, "local_locked", clientIP)
			locked = true
		} else {
			_, locked = s.store.GetDeviceLock(normApp, deviceID, true)
		}
		if locked {
			resp := PublicDecision{
				OK:            true,
				Pass:          false,
				Code:          "device_locked",
				App:           normApp,
				PermanentLock: true,
			}
			resp.Allow.OAuth = false
			resp.Allow.Form = true
			resp.Allow.Registration = false
			writeJSON(writer, http.StatusOK, resp)
			return
		}
	}
	cookie, _ := request.Cookie(s.config.CookieName)
	cookieValue := ""
	if cookie != nil {
		cookieValue = cookie.Value
	}
	ownHost := request.Host
	if forwarded := strings.TrimSpace(request.Header.Get("X-Forwarded-Host")); forwarded != "" {
		ownHost = strings.Split(forwarded, ",")[0]
	}
	queryParams := map[string]string{}
	for k, vals := range request.URL.Query() {
		if len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			queryParams[k] = strings.TrimSpace(vals[0])
		}
	}
	result := s.gate.Check(CheckInput{
		AppID:      appID,
		InviteCode: inviteCode,
		Signals: RequestSignals{
			Referer:      request.Referer(),
			ExtraReferer: extraReferer,
			RequestPath:  request.URL.RequestURI(),
			UserAgent:    request.UserAgent(),
			OwnHost:      ownHost,
		},
		ClientIP:    s.clientIP(request),
		CookieValue: cookieValue,
		LinkToken:   strings.TrimSpace(request.URL.Query().Get("s")),
		QueryParams: queryParams,
	})
	if result.SetCookie != nil {
		http.SetCookie(writer, result.SetCookie)
	}
	code := publicReasonCode(result.Decision.Reason)
	permanentLock := isAppClient && isPermanentLockCode(code)
	if permanentLock && deviceID != "" {
		_, _ = s.store.RecordDeviceLock(result.AppID, deviceID, inviteCode, code, clientIP)
	}
	response := PublicDecision{
		OK:            result.Decision.Mode != ModeBlocked,
		Code:          code,
		App:           result.AppID,
		LinkToken:     result.LinkToken,
		Params:        result.Params,
		Values:        result.Values,
		PermanentLock: permanentLock,
	}
	response.Allow.OAuth = result.Decision.AllowOAuth
	response.Allow.Form = true
	response.Allow.Registration = result.Decision.AllowRegistration
	response.Pass = response.OK && response.Allow.OAuth
	writeJSON(writer, http.StatusOK, response)
}

func isPermanentLockCode(code string) bool {
	switch code {
	case "invite_disabled", "access_restricted", "session_locked", "source_blocked",
		"region_blocked", "region_unknown", "token_invalid", "condition_failed", "device_locked":
		return true
	default:
		return false
	}
}

func publicReasonCode(reason string) string {
	switch reason {
	case "live":
		return "allowed"
	case "source_blocked":
		return "source_blocked"
	case "region_blocked":
		return "region_blocked"
	case "region_unknown":
		return "region_unknown"
	case "invite_unavailable":
		return "invite_not_found"
	case "invite_disabled":
		return "invite_disabled"
	case "review_window":
		return "access_restricted"
	case "dynamic_invalid":
		return "token_invalid"
	case "dynamic_form", "sticky_form":
		return "session_locked"
	case "condition_failed":
		return "condition_failed"
	default:
		return "restricted"
	}
}

func (s *Server) clientIP(request *http.Request) string {
	if s.config.TrustProxyHeaders {
		if forwarded := request.Header.Get("X-Forwarded-For"); forwarded != "" {
			return strings.TrimSpace(strings.Split(forwarded, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return request.RemoteAddr
}

func (s *Server) applyCORS(writer http.ResponseWriter, request *http.Request) {
	origin := request.Header.Get("Origin")
	if origin == "" {
		return
	}
	allowed := false
	for _, candidate := range s.config.AllowedOrigins {
		if candidate == "*" || candidate == origin {
			allowed = true
			break
		}
	}
	if allowed {
		writer.Header().Set("Access-Control-Allow-Origin", origin)
		writer.Header().Set("Access-Control-Allow-Credentials", "true")
		writer.Header().Set("Vary", "Origin")
	}
	writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	writer.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
}

func (s *Server) withAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if len(s.adminToken) == 0 {
			writeError(writer, http.StatusServiceUnavailable, "admin token is not configured")
			return
		}
		provided := strings.TrimSpace(request.Header.Get("X-Admin-Token"))
		if auth := strings.TrimSpace(request.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
		if subtle.ConstantTimeCompare([]byte(provided), s.adminToken) != 1 {
			writeError(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(writer, request)
	}
}

func (s *Server) redactSettings(settings Settings) Settings {
	amap, tencent := effectiveGeoKeys(s.config, settings)
	settings.AmapIPAPIKey = ""
	settings.TencentIPAPIKey = ""
	settings.AmapIPKeySet = amap != ""
	settings.TencentIPKeySet = tencent != ""
	settings.Umami.APITokenSet = strings.TrimSpace(settings.Umami.APIToken) != ""
	settings.Umami.PasswordSet = strings.TrimSpace(settings.Umami.Password) != ""
	settings.Umami.APIToken = ""
	settings.Umami.Password = ""
	settings.Umami.ClearAPIToken = false
	settings.Umami.ClearPassword = false
	return settings
}

func (s *Server) enrichDeviceLockGeo(lock DeviceLock) DeviceLock {
	if lock.ClientIP == "" || (lock.Province != "" || lock.City != "") || s.gate == nil || s.gate.geo == nil {
		return lock
	}
	province, city := s.gate.geo.Lookup(lock.ClientIP)
	lock.Province = province
	lock.City = city
	return lock
}

func (s *Server) handleAdminState(writer http.ResponseWriter, _ *http.Request) {
	state := s.store.Snapshot()
	state.Settings = s.redactSettings(state.Settings)
	state.Sessions = nil
	for key, lock := range state.DeviceLocks {
		state.DeviceLocks[key] = s.enrichDeviceLockGeo(lock)
	}
	for id, app := range state.Apps {
		if app.WebhookSecret != "" {
			app.WebhookSecret = "********"
			state.Apps[id] = app
		}
	}
	writeJSON(writer, http.StatusOK, state)
}

func (s *Server) handleListDeviceLocks(writer http.ResponseWriter, request *http.Request) {
	appID := strings.TrimSpace(request.URL.Query().Get("app"))
	if appID == "" {
		appID = strings.TrimSpace(request.URL.Query().Get("app_id"))
	}
	locks := s.store.ListDeviceLocks(appID)
	for i, lock := range locks {
		locks[i] = s.enrichDeviceLockGeo(lock)
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "locks": locks})
}

func (s *Server) handleUnlockDeviceLock(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		AppID    string `json:"app_id"`
		App      string `json:"app"`
		DeviceID string `json:"device_id"`
		Device   string `json:"deviceId"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	appID := strings.TrimSpace(body.AppID)
	if appID == "" {
		appID = strings.TrimSpace(body.App)
	}
	deviceID := strings.TrimSpace(body.DeviceID)
	if deviceID == "" {
		deviceID = strings.TrimSpace(body.Device)
	}
	if appID == "" || deviceID == "" {
		writeError(writer, http.StatusBadRequest, "app_id and device_id are required")
		return
	}
	removed, err := s.store.UnlockDeviceLock(appID, deviceID)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "removed": removed})
}

func (s *Server) handleAdminSettings(writer http.ResponseWriter, request *http.Request) {
	var update SettingsUpdate
	if err := decodeBody(request, &update); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	current := s.store.Snapshot().Settings
	if update.AmapIPAPIKey != nil && strings.TrimSpace(*update.AmapIPAPIKey) == "" {
		existing := current.AmapIPAPIKey
		update.AmapIPAPIKey = &existing
	}
	if update.TencentIPAPIKey != nil && strings.TrimSpace(*update.TencentIPAPIKey) == "" {
		existing := current.TencentIPAPIKey
		update.TencentIPAPIKey = &existing
	}
	if update.Umami != nil {
		if update.Umami.ClearAPIToken {
			update.Umami.APIToken = ""
		} else if strings.TrimSpace(update.Umami.APIToken) == "" {
			update.Umami.APIToken = current.Umami.APIToken
		}
		if update.Umami.ClearPassword {
			update.Umami.Password = ""
		} else if strings.TrimSpace(update.Umami.Password) == "" {
			update.Umami.Password = current.Umami.Password
		}
		update.Umami.APITokenSet = false
		update.Umami.PasswordSet = false
		update.Umami.ClearAPIToken = false
		update.Umami.ClearPassword = false
	}
	settings, err := s.store.UpdateSettings(update)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	if resolver, ok := s.gate.geo.(*GeoResolver); ok {
		amap, tencent := effectiveGeoKeys(s.config, settings)
		resolver.SetAPIKeys(amap, tencent)
	}
	settings = s.redactSettings(settings)
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "settings": settings})
}

func validateAppIDInput(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("app id is required")
	}
	for _, r := range trimmed {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !valid {
			return "", errors.New("app id can only contain letters, numbers, hyphens, and underscores")
		}
	}
	cleaned := strings.Trim(strings.ToLower(trimmed), "-_")
	if cleaned == "" {
		return "", errors.New("app id must contain at least one letter or number")
	}
	return cleaned, nil
}

func (s *Server) handleSaveApp(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ID                  string  `json:"id"`
		Name                string  `json:"name"`
		Type                *string `json:"type"`
		BaseURL             string  `json:"base_url"`
		LinkParam           string  `json:"link_param"`
		UmamiSite           string  `json:"umami_site"`
		ArtifactURLTemplate *string `json:"artifact_url_template"`
		WebhookURL          *string `json:"webhook_url"`
		WebhookSecret       *string `json:"webhook_secret"`
		CreateOnly          bool    `json:"create_only"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	appID, err := validateAppIDInput(body.ID)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	if body.CreateOnly {
		if appID == DefaultAppID {
			writeError(writer, http.StatusBadRequest, "app id 'default' is reserved")
			return
		}
		if _, exists := s.store.App(appID); exists {
			writeError(writer, http.StatusConflict, "app id already exists")
			return
		}
	}
	if body.Type != nil && strings.TrimSpace(*body.Type) != "" && normalizeAppType(*body.Type) == "" {
		writeError(writer, http.StatusBadRequest, "type must be web or app")
		return
	}
	if body.WebhookURL != nil {
		whCheck := strings.TrimSpace(*body.WebhookURL)
		if whCheck != "" && !strings.HasPrefix(whCheck, "http://") && !strings.HasPrefix(whCheck, "https://") {
			writeError(writer, http.StatusBadRequest, "webhook_url must start with http:// or https://")
			return
		}
	}
	app, err := s.store.SaveAppFull(appID, body.Name, body.BaseURL, body.LinkParam, body.UmamiSite)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	if body.Type != nil && strings.TrimSpace(*body.Type) != "" {
		updated, terr := s.store.UpdateAppType(app.ID, *body.Type)
		if terr != nil {
			writeError(writer, http.StatusInternalServerError, terr.Error())
			return
		}
		app = updated
	}
	if body.ArtifactURLTemplate != nil || body.WebhookURL != nil || body.WebhookSecret != nil {
		art := app.ArtifactURLTemplate
		if body.ArtifactURLTemplate != nil {
			art = *body.ArtifactURLTemplate
		}
		wh := app.WebhookURL
		if body.WebhookURL != nil {
			wh = *body.WebhookURL
		}
		sec := ""
		secProvided := false
		if body.WebhookSecret != nil {
			val := strings.TrimSpace(*body.WebhookSecret)
			if val != "" && val != "********" {
				sec = val
				secProvided = true
			}
		}
		updated, uerr := s.store.UpdateAppIntegrations(app.ID, art, wh, sec, secProvided)
		if uerr != nil {
			writeError(writer, http.StatusInternalServerError, uerr.Error())
			return
		}
		app = updated
	}
	if app.WebhookSecret != "" {
		app.WebhookSecret = "********"
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "app": app})
}

func (s *Server) handleAppFields(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ID     string     `json:"id"`
		Fields []AppField `json:"fields"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	app, err := s.store.UpdateAppFields(body.ID, body.Fields)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrAppNotFound) {
			status = http.StatusNotFound
		}
		writeError(writer, status, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "app": app})
}

func (s *Server) handleAppPolicy(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ID     string          `json:"id"`
		Policy *PolicyOverride `json:"policy"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	app, err := s.store.UpdateAppPolicy(body.ID, body.Policy)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrAppNotFound) {
			status = http.StatusNotFound
		}
		writeError(writer, status, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "app": app})
}

func (s *Server) handleDeleteApp(writer http.ResponseWriter, request *http.Request) {
	if err := s.store.DeleteApp(request.URL.Query().Get("id")); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrAppNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, ErrAppProtected) {
			status = http.StatusBadRequest
		}
		writeError(writer, status, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSaveInvite(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		AppID   string             `json:"app_id"`
		Code    string             `json:"code"`
		Note    *string            `json:"note"`
		Params  *map[string]string `json:"params"`
		Enabled bool               `json:"enabled"`
		Live    *bool              `json:"live"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	appID := normalizeAppID(body.AppID)
	live := !s.store.EffectiveSettingsForApp(appID).InviteDefaultReview
	if body.Live != nil {
		live = *body.Live
	}
	invite, err := s.store.SaveInviteInApp(appID, body.Code, body.Enabled, live, body.Note, body.Params)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAppNotFound) {
			status = http.StatusNotFound
		}
		writeError(writer, status, err.Error())
		return
	}
	if app, ok := s.store.App(appID); ok && strings.TrimSpace(app.WebhookURL) != "" {
		go dispatchInviteWebhook(app, "invite.saved", invite, false)
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "invite": invite})
}

func (s *Server) handleRebuildInvites(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		AppID string `json:"app_id"`
		App   string `json:"app"`
		Code  string `json:"code"`
	}
	if request.Body != nil {
		_ = json.NewDecoder(request.Body).Decode(&body)
	}
	appID := strings.TrimSpace(request.URL.Query().Get("app"))
	if appID == "" {
		appID = strings.TrimSpace(body.AppID)
	}
	if appID == "" {
		appID = strings.TrimSpace(body.App)
	}
	code := strings.TrimSpace(request.URL.Query().Get("code"))
	if code == "" {
		code = strings.TrimSpace(body.Code)
	}
	app, ok := s.store.App(appID)
	if !ok {
		writeError(writer, http.StatusNotFound, "应用不存在")
		return
	}
	if strings.TrimSpace(app.WebhookURL) == "" {
		writeError(writer, http.StatusBadRequest, "该应用尚未配置 Webhook 地址，无法触发重新打包")
		return
	}
	state := s.store.Snapshot()
	targets := make([]Invite, 0)
	upperCode := strings.ToUpper(code)
	for _, inv := range state.Invites {
		invApp := inv.AppID
		if invApp == "" {
			invApp = DefaultAppID
		}
		if invApp != app.ID {
			continue
		}
		if upperCode != "" && strings.ToUpper(inv.Code) != upperCode {
			continue
		}
		targets = append(targets, inv)
	}
	if upperCode != "" && len(targets) == 0 {
		writeError(writer, http.StatusNotFound, "渠道链接不存在")
		return
	}
	codes := make([]string, 0, len(targets))
	for _, inv := range targets {
		codes = append(codes, inv.Code)
		go dispatchInviteWebhook(app, "invite.rebuild", inv, true)
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"ok":     true,
		"app_id": app.ID,
		"queued": len(codes),
		"codes":  codes,
	})
}

func dispatchInviteWebhook(app App, event string, invite Invite, force bool) {
	urlStr := strings.TrimSpace(app.WebhookURL)
	if urlStr == "" {
		return
	}
	bodyMap := map[string]any{
		"event":  event,
		"app_id": app.ID,
		"code":   invite.Code,
		"invite": invite,
		"ts":     time.Now().UTC().Unix(),
	}
	if force {
		bodyMap["force"] = true
	}
	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	// 严格最多尝试 2 次（初次 + 1 次重试），绝不无限重试
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-RG-Event", event)
		if app.WebhookSecret != "" {
			mac := hmac.New(sha256.New, []byte(app.WebhookSecret))
			_, _ = mac.Write(payload)
			req.Header.Set("X-RG-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				return
			}
		}
		if attempt == 0 {
			time.Sleep(1500 * time.Millisecond)
		}
	}
	log.Printf("webhook dispatch failed app=%s code=%s url=%s", app.ID, invite.Code, urlStr)
}

func (s *Server) handleDeleteInvite(writer http.ResponseWriter, request *http.Request) {
	appID := request.URL.Query().Get("app")
	if err := s.store.DeleteInviteInApp(appID, request.URL.Query().Get("code")); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInviteNotFound) {
			status = http.StatusNotFound
		}
		writeError(writer, status, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUmamiOverview(writer http.ResponseWriter, request *http.Request) {
	limit, _ := strconv.Atoi(request.URL.Query().Get("limit"))
	force := request.URL.Query().Get("force") == "1"
	site := request.URL.Query().Get("site")
	result, err := s.umami.FetchOverview(
		request.Context(),
		s.store.Snapshot().Settings.Umami,
		site,
		request.URL.Query().Get("range"),
		limit,
		force,
	)
	if err != nil {
		writeError(writer, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "result": result})
}

func (s *Server) handleUmamiReferers(writer http.ResponseWriter, request *http.Request) {
	limit, _ := strconv.Atoi(request.URL.Query().Get("limit"))
	force := request.URL.Query().Get("force") == "1"
	site := request.URL.Query().Get("site")
	result, err := s.umami.FetchReferersForSite(
		request.Context(),
		s.store.Snapshot().Settings.Umami,
		site,
		request.URL.Query().Get("range"),
		limit,
		force,
	)
	if err != nil {
		writeError(writer, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "result": result})
}

func (s *Server) handleBlockReferer(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		AppID string `json:"app_id"`
		Rule  string `json:"rule"`
	}
	if err := decodeBody(request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	blocked, err := s.store.AddBlockedRefererForApp(body.AppID, body.Rule)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "blocked_referers": blocked})
}

func (s *Server) handleAdmin(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/admin" && request.URL.Path != "/admin/" {
		http.NotFound(writer, request)
		return
	}
	if request.URL.Path == "/admin" {
		writer.Header().Set("Location", "admin/")
		writer.WriteHeader(http.StatusTemporaryRedirect)
		return
	}
	raw, err := webFiles.ReadFile("web/admin.html")
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = writer.Write(raw)
}

func (s *Server) handleCheck(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" {
		http.NotFound(writer, request)
		return
	}
	raw, err := webFiles.ReadFile("web/check.html")
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = writer.Write(raw)
}

func (s *Server) handleTokensCSS(writer http.ResponseWriter, _ *http.Request) {
	raw, err := webFiles.ReadFile("web/tokens.css")
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writer.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = writer.Write(raw)
}

func (s *Server) handleStaticAsset(filePath, contentType string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		raw, err := webFiles.ReadFile(filePath)
		if err != nil {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", contentType)
		writer.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = writer.Write(raw)
	}
}

func (s *Server) handleSDK(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = io.WriteString(writer, `(function(w){
var script=document.currentScript,selfUrl=script&&script.src?script.src.replace(/\/sdk\.js(?:\?.*)?$/,""):"";
var base=(w.REVIEW_GUARD_BASE||w.LINK_GATE_BASE||selfUrl||"").replace(/\/+$/,"");
var SOURCE_KEYS=["utm_source","utm_medium","utm_campaign","from","source","src","channel","via"];
function readParams(){
  try{return new URLSearchParams(w.location?w.location.search:"");}catch(_){return new URLSearchParams();}
}
function normalizeOpts(tokenOrOpts){
  if(typeof tokenOrOpts==="string")return{token:tokenOrOpts};
  if(tokenOrOpts&&typeof tokenOrOpts==="object")return tokenOrOpts;
  return{};
}
function externalReferrer(){
  try{
    var r=String((w.document&&w.document.referrer)||"").trim();
    if(!r)return"";
    var u=new URL(r);
    if(w.location&&u.hostname&&u.hostname.toLowerCase()===String(w.location.hostname||"").toLowerCase())return"";
    return r;
  }catch(_){return"";}
}
function decide(invite,tokenOrOpts){
  var opts=normalizeOpts(tokenOrOpts);
  var p=readParams();
  var app=String(opts.app!=null?opts.app:(p.get("app")||p.get("a")||w.REVIEW_GUARD_APP||"")).trim();
  var code=String(invite!=null?invite:(p.get("invite")||p.get("i")||p.get("c")||p.get("ch")||"")).trim();
  var token=opts.token!=null?String(opts.token).trim():(opts.syncFromUrl!==false?String(p.get("s")||"").trim():"");
  var ref=opts.ref!=null?String(opts.ref).trim():(String(p.get("ref")||"").trim()||externalReferrer());
  var q=new URLSearchParams();
  if(app)q.set("app",app);
  q.set("invite",code);
  if(token)q.set("s",token);
  if(ref)q.set("ref",ref);
  for(var i=0;i<SOURCE_KEYS.length;i++){
    var k=SOURCE_KEYS[i],v=p.get(k);
    if(v)q.set(k,v);
  }
  return fetch(base+"/v1/decide?"+q.toString(),{credentials:"include",cache:"no-store"})
    .then(function(r){if(!r.ok)throw new Error("guard request failed ("+r.status+")");return r.json();});
}
function check(invite,opts){
  opts=normalizeOpts(opts);
  var p=readParams();
  var code=String(invite!=null?invite:(p.get("invite")||p.get("i")||"")).trim();
  return decide(code,opts).then(function(data){
    var allow=(data&&data.allow)||{};
    var ok=Boolean(data&&data.ok);
    var pass=Boolean(data&&typeof data.pass==="boolean"?data.pass:(ok&&allow.oauth));
    var linkToken=String((data&&data.link_token)||"").trim();
    if(opts.syncUrl!==false&&linkToken&&w.history&&w.history.replaceState&&w.location){
      var next=readParams();
      if(data&&data.app&&data.app!=="default")next.set("app",data.app);
      if(code)next.set("invite",code);
      next.set("s",linkToken);
      w.history.replaceState(null,"",w.location.pathname+"?"+next.toString());
    }
    return{
      ok:ok,
      pass:pass,
      allowed:pass,
      blocked:!pass,
      code:String((data&&data.code)||(pass?"allowed":"restricted")),
      app:String((data&&data.app)||"default"),
      invite:code,
      params:(data&&data.params)||{},
      linkToken:linkToken,
      allow:{oauth:Boolean(allow.oauth),form:Boolean(allow.form),registration:Boolean(allow.registration)},
      raw:data
    };
  });
}
function canPass(invite,opts){
  return check(invite,opts).then(function(res){return res.pass;});
}
function guard(invite,opts){
  opts=normalizeOpts(opts);
  return check(invite,opts).then(function(res){
    if(res.pass&&typeof opts.onPass==="function")opts.onPass(res);
    else if(!res.pass&&typeof opts.onBlock==="function")opts.onBlock(res);
    return res;
  }).catch(function(err){
    if(typeof opts.onError==="function")opts.onError(err);
    throw err;
  });
}
var api={decide:decide,check:check,canPass:canPass,guard:guard};
w.ReviewGuard=api;w.LinkGate=api;w.ReviewBlock=api;w.InviteGate=api;
})(window);
`)
}

func decodeBody(request *http.Request, out any) error {
	defer request.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(request.Body, 1<<20))
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]any{"ok": false, "error": message})
}
