package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Gate struct {
	store      *Store
	secret     []byte
	cookieName string
	secure     bool
	geo        GeoLookup
}

type cookiePayload struct {
	App     string `json:"a,omitempty"`
	Code    string `json:"c"`
	Kind    string `json:"k"`
	Mode    string `json:"m,omitempty"`
	Nonce   string `json:"n,omitempty"`
	Rule    string `json:"r,omitempty"`
	Expires int64  `json:"e"`
}

type CheckInput struct {
	AppID       string
	InviteCode  string
	Signals     RequestSignals
	ClientIP    string
	Province    string
	City        string
	CookieValue string
	LinkToken   string
	QueryParams map[string]string
}

type CheckResult struct {
	AppID     string
	Decision  Decision
	SetCookie *http.Cookie
	LinkToken string
	Params    map[string]string
	Values    map[string]any
}

func NewGate(store *Store, secret, cookieName string, secure bool, geo GeoLookup) *Gate {
	if strings.TrimSpace(secret) == "" {
		secret = "development-cookie-secret"
	}
	if strings.TrimSpace(cookieName) == "" {
		cookieName = "_vs"
	}
	return &Gate{
		store:      store,
		secret:     []byte(secret),
		cookieName: cookieName,
		secure:     secure,
		geo:        geo,
	}
}

func (g *Gate) sign(payload cookiePayload) string {
	raw, _ := json.Marshal(payload)
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, g.secret)
	_, _ = mac.Write([]byte(body))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:18])
	return body + "." + signature
}

func (g *Gate) verify(raw string) (cookiePayload, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 2 {
		return cookiePayload{}, false
	}
	mac := hmac.New(sha256.New, g.secret)
	_, _ = mac.Write([]byte(parts[0]))
	expected := mac.Sum(nil)[:18]
	supplied, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(supplied, expected) {
		return cookiePayload{}, false
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return cookiePayload{}, false
	}
	var payload cookiePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return cookiePayload{}, false
	}
	if payload.Expires < time.Now().Unix() {
		return cookiePayload{}, false
	}
	return payload, true
}

func (g *Gate) makeSessionCookie(appID, inviteCode, kind, rule string, ttl time.Duration) *http.Cookie {
	id := "GA1.2." + randomDigits(10) + "." + strconv.FormatInt(time.Now().Unix(), 10)
	_ = g.store.SaveSession(id, BrowserSession{
		AppID:     normalizeAppID(appID),
		Invite:    inviteCode,
		Kind:      kind,
		Rule:      rule,
		ExpiresAt: time.Now().Add(ttl).UTC(),
	})
	return &http.Cookie{
		Name:     g.cookieName,
		Value:    id,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		Expires:  time.Now().Add(ttl),
		Secure:   g.secure,
		SameSite: http.SameSiteLaxMode,
	}
}

func randomDigits(length int) string {
	raw := make([]byte, length)
	_, _ = rand.Read(raw)
	for index := range raw {
		raw[index] = '0' + raw[index]%10
	}
	return string(raw)
}

func (g *Gate) makeLinkToken(invite Invite, settings Settings, mode string) string {
	if !settings.DynamicLinks || !invite.Enabled {
		return ""
	}
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ttl := time.Duration(settings.DynamicLinkTTLHours) * time.Hour
	appID := normalizeAppID(invite.AppID)
	payload := cookiePayload{
		Code:    invite.Code,
		Kind:    "l",
		Mode:    mode,
		Nonce:   base64.RawURLEncoding.EncodeToString(nonce),
		Expires: time.Now().Add(ttl).Unix(),
	}
	if appID != DefaultAppID {
		payload.App = appID
	}
	return g.sign(payload)
}

func parseBoolLike(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true, true
	case "false", "0", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func buildTypedValues(fields []AppField, params map[string]string) map[string]any {
	if len(fields) == 0 && len(params) == 0 {
		return nil
	}
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		raw, ok := params[f.Key]
		if !ok || strings.TrimSpace(raw) == "" {
			raw = f.Default
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		switch f.Type {
		case FieldNumber:
			if n, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil {
				out[f.Key] = n
			} else {
				out[f.Key] = raw
			}
		case FieldBool:
			if b, ok := parseBoolLike(raw); ok {
				out[f.Key] = b
			} else {
				out[f.Key] = raw
			}
		default:
			out[f.Key] = raw
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func checkFieldConditions(fields []AppField, inviteParams, queryParams map[string]string) bool {
	if len(fields) == 0 || len(queryParams) == 0 {
		return true
	}
	for _, f := range fields {
		if f.Op == "" {
			continue
		}
		supplied, provided := queryParams[f.Key]
		if !provided || strings.TrimSpace(supplied) == "" {
			continue
		}
		target, ok := inviteParams[f.Key]
		if !ok || strings.TrimSpace(target) == "" {
			target = f.Default
		}
		if strings.TrimSpace(target) == "" {
			continue
		}
		switch f.Type {
		case FieldNumber:
			actual, errA := strconv.ParseFloat(strings.TrimSpace(supplied), 64)
			expected, errE := strconv.ParseFloat(strings.TrimSpace(target), 64)
			if errA != nil || errE != nil {
				return false
			}
			switch f.Op {
			case ">=":
				if !(actual >= expected) {
					return false
				}
			case ">":
				if !(actual > expected) {
					return false
				}
			case "<=":
				if !(actual <= expected) {
					return false
				}
			case "<":
				if !(actual < expected) {
					return false
				}
			case "==":
				if !(actual == expected) {
					return false
				}
			case "!=":
				if !(actual != expected) {
					return false
				}
			}
		case FieldBool:
			actual, okA := parseBoolLike(supplied)
			expected, okE := parseBoolLike(target)
			if !okA || !okE {
				return false
			}
			if f.Op == "==" && actual != expected {
				return false
			}
		default:
			actual := strings.TrimSpace(supplied)
			expected := strings.TrimSpace(target)
			switch f.Op {
			case "==":
				if actual != expected {
					return false
				}
			case "!=":
				if actual == expected {
					return false
				}
			case "contains":
				if !strings.Contains(strings.ToLower(actual), strings.ToLower(expected)) {
					return false
				}
			}
		}
	}
	return true
}

func (g *Gate) Check(input CheckInput) CheckResult {
	appID := normalizeAppID(input.AppID)
	app, _ := g.store.App(appID)
	settings := g.store.EffectiveSettingsForApp(appID)
	invite, exists := g.store.InviteInApp(appID, input.InviteCode)
	if !exists {
		return CheckResult{
			AppID: appID,
			Decision: Decision{
				Mode:       ModeForm,
				Reason:     "invite_unavailable",
				AllowOAuth: false,
			},
		}
	}
	params := cloneParams(invite.Params)
	values := buildTypedValues(app.Fields, invite.Params)
	closedTTL := time.Duration(settings.ClosedCookieDays) * 24 * time.Hour
	if !invite.Enabled {
		result := CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:       ModeForm,
				Reason:     "invite_disabled",
				AllowOAuth: false,
			},
		}
		if settings.ClosedCookieEnabled {
			result.SetCookie = g.makeSessionCookie(appID, invite.Code, "p", "", closedTTL)
		}
		return result
	}

	tokenSupplied := strings.TrimSpace(input.LinkToken) != ""
	linkPayload, linkOK := g.verify(input.LinkToken)
	linkOK = linkOK && linkPayload.Kind == "l" && linkPayload.Code == invite.Code && normalizeAppID(linkPayload.App) == appID
	session, sessionOK := g.store.Session(input.CookieValue)
	sessionOK = sessionOK && session.Invite == invite.Code && normalizeAppID(session.AppID) == appID

	refererRule := MatchedReferer(settings.BlockedReferers, input.Signals)
	if sessionOK && session.Kind == "b" {
		refererRule = session.Rule
	}
	if refererRule != "" {
		result := CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeBlocked,
				Reason:            "source_blocked",
				AllowOAuth:        false,
				AllowRegistration: false,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		ttl := time.Duration(settings.BlockCookieTTLHours) * time.Hour
		result.SetCookie = g.makeSessionCookie(appID, invite.Code, "b", refererRule, ttl)
		return result
	}

	if len(settings.BlockedRegions) > 0 {
		province, city := input.Province, input.City
		if province == "" && city == "" && g.geo != nil {
			province, city = g.geo.Lookup(input.ClientIP)
		}
		matched := matchedRegion(settings.BlockedRegions, province, city)
		if matched {
			return CheckResult{
				AppID:  appID,
				Params: params,
				Values: values,
				Decision: Decision{
					Mode:              ModeBlocked,
					Reason:            "region_blocked",
					AllowOAuth:        false,
					AllowRegistration: false,
				},
				LinkToken: g.makeLinkToken(invite, settings, "f"),
			}
		}
		if province == "" && city == "" && settings.FailClosedRegion {
			return CheckResult{
				AppID:  appID,
				Params: params,
				Values: values,
				Decision: Decision{
					Mode:              ModeBlocked,
					Reason:            "region_unknown",
					AllowOAuth:        false,
					AllowRegistration: false,
				},
				LinkToken: g.makeLinkToken(invite, settings, "f"),
			}
		}
	}

	if !invite.Live {
		result := CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "review_window",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		if settings.ClosedCookieEnabled {
			result.SetCookie = g.makeSessionCookie(appID, invite.Code, "p", "", closedTTL)
		}
		return result
	}

	if !checkFieldConditions(app.Fields, invite.Params, input.QueryParams) {
		return CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "condition_failed",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
		}
	}

	reviewTTL := time.Duration(settings.ReviewTTLHours) * time.Hour
	if tokenSupplied && !linkOK {
		result := CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "dynamic_invalid",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		if settings.StickyReview {
			result.SetCookie = g.makeSessionCookie(appID, invite.Code, "r", "", reviewTTL)
		}
		return result
	}
	if linkOK && linkPayload.Mode == "f" {
		result := CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "dynamic_form",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
		}
		if settings.StickyReview {
			result.SetCookie = g.makeSessionCookie(appID, invite.Code, "r", "", reviewTTL)
		}
		return result
	}

	if sessionOK && (session.Kind == "p" || (settings.StickyReview && session.Kind == "r")) {
		return CheckResult{
			AppID:  appID,
			Params: params,
			Values: values,
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "sticky_form",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
		}
	}

	result := CheckResult{
		AppID:  appID,
		Params: params,
		Values: values,
		Decision: Decision{
			Mode:              ModeOAuth,
			Reason:            "live",
			AllowOAuth:        true,
			AllowRegistration: true,
		},
	}
	if !linkOK {
		result.LinkToken = g.makeLinkToken(invite, settings, "o")
	}
	return result
}

func matchedRegion(blocked []string, province, city string) bool {
	province = normalizeRegion(province)
	city = normalizeRegion(city)
	for _, raw := range blocked {
		rule := normalizeRegion(raw)
		if rule == "" {
			continue
		}
		if rule == province || rule == city {
			return true
		}
	}
	return false
}

func normalizeRegion(raw string) string {
	value := strings.TrimSpace(raw)
	replacements := []string{
		"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区",
		"自治区", "自治州", "省", "市",
	}
	for _, suffix := range replacements {
		value = strings.TrimSuffix(value, suffix)
	}
	return strings.TrimSpace(value)
}
