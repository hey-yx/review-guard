package main

import (
	"crypto/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Gate struct {
	store      *Store
	cookieName string
	secure     bool
	geo        GeoLookup
}

type CheckInput struct {
	AppID       string
	InviteCode  string
	Signals     RequestSignals
	ClientIP    string
	Province    string
	City        string
	CookieValue string
	QueryParams map[string]string
}

type CheckResult struct {
	AppID     string
	Decision  Decision
	SetCookie *http.Cookie
	Params    map[string]string
	Values    map[string]any
}

func NewGate(store *Store, _ string, cookieName string, secure bool, geo GeoLookup) *Gate {
	if strings.TrimSpace(cookieName) == "" {
		cookieName = "_vs"
	}
	return &Gate{
		store:      store,
		cookieName: cookieName,
		secure:     secure,
		geo:        geo,
	}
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

	return CheckResult{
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
