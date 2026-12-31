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
	geo        *XDBReader
}

type cookiePayload struct {
	Code    string `json:"c"`
	Kind    string `json:"k"`
	Mode    string `json:"m,omitempty"`
	Nonce   string `json:"n,omitempty"`
	Rule    string `json:"r,omitempty"`
	Expires int64  `json:"e"`
}

type CheckInput struct {
	InviteCode  string
	Signals     RequestSignals
	ClientIP    string
	Province    string
	City        string
	CookieValue string
	LinkToken   string
}

type CheckResult struct {
	Decision  Decision
	SetCookie *http.Cookie
	LinkToken string
}

func NewGate(store *Store, secret, cookieName string, secure bool, geo *XDBReader) *Gate {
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

func (g *Gate) makeSessionCookie(inviteCode, kind, rule string, ttl time.Duration) *http.Cookie {
	id := "GA1.2." + randomDigits(10) + "." + strconv.FormatInt(time.Now().Unix(), 10)
	_ = g.store.SaveSession(id, BrowserSession{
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
	return g.sign(cookiePayload{
		Code:    invite.Code,
		Kind:    "l",
		Mode:    mode,
		Nonce:   base64.RawURLEncoding.EncodeToString(nonce),
		Expires: time.Now().Add(ttl).Unix(),
	})
}

func (g *Gate) Check(input CheckInput) CheckResult {
	settings := g.store.Snapshot().Settings
	invite, exists := g.store.Invite(input.InviteCode)
	if !exists {
		return CheckResult{Decision: Decision{
			Mode:       ModeForm,
			Reason:     "invite_unavailable",
			AllowOAuth: false,
		}}
	}
	closedTTL := time.Duration(settings.ClosedCookieDays) * 24 * time.Hour
	if !invite.Enabled {
		result := CheckResult{
			Decision: Decision{
				Mode:       ModeForm,
				Reason:     "invite_disabled",
				AllowOAuth: false,
			},
		}
		if settings.ClosedCookieEnabled {
			result.SetCookie = g.makeSessionCookie(invite.Code, "p", "", closedTTL)
		}
		return result
	}

	tokenSupplied := strings.TrimSpace(input.LinkToken) != ""
	linkPayload, linkOK := g.verify(input.LinkToken)
	linkOK = linkOK && linkPayload.Kind == "l" && linkPayload.Code == invite.Code
	session, sessionOK := g.store.Session(input.CookieValue)
	sessionOK = sessionOK && session.Invite == invite.Code

	refererRule := MatchedReferer(settings.BlockedReferers, input.Signals)
	if sessionOK && session.Kind == "b" {
		refererRule = session.Rule
	}
	if refererRule != "" {
		result := CheckResult{
			Decision: Decision{
				Mode:              ModeBlocked,
				Reason:            "source_blocked",
				AllowOAuth:        false,
				AllowRegistration: false,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		ttl := time.Duration(settings.BlockCookieTTLHours) * time.Hour
		result.SetCookie = g.makeSessionCookie(invite.Code, "b", refererRule, ttl)
		return result
	}

	if len(settings.BlockedRegions) > 0 {
		province, city := input.Province, input.City
		if province == "" && city == "" && g.geo != nil {
			province, city = g.geo.Lookup(input.ClientIP)
		}
		matched := matchedRegion(settings.BlockedRegions, province, city)
		if matched {
			return CheckResult{Decision: Decision{
				Mode:              ModeBlocked,
				Reason:            "region_blocked",
				AllowOAuth:        false,
				AllowRegistration: false,
			}, LinkToken: g.makeLinkToken(invite, settings, "f")}
		}
		if province == "" && city == "" && settings.FailClosedRegion {
			return CheckResult{Decision: Decision{
				Mode:              ModeBlocked,
				Reason:            "region_unknown",
				AllowOAuth:        false,
				AllowRegistration: false,
			}, LinkToken: g.makeLinkToken(invite, settings, "f")}
		}
	}

	if !invite.Live {
		result := CheckResult{
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "review_window",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		if settings.ClosedCookieEnabled {
			result.SetCookie = g.makeSessionCookie(invite.Code, "p", "", closedTTL)
		}
		return result
	}

	reviewTTL := time.Duration(settings.ReviewTTLHours) * time.Hour
	if tokenSupplied && !linkOK {
		result := CheckResult{
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "dynamic_invalid",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
			LinkToken: g.makeLinkToken(invite, settings, "f"),
		}
		if settings.StickyReview {
			result.SetCookie = g.makeSessionCookie(invite.Code, "r", "", reviewTTL)
		}
		return result
	}
	if linkOK && linkPayload.Mode == "f" {
		result := CheckResult{
			Decision: Decision{
				Mode:              ModeForm,
				Reason:            "dynamic_form",
				AllowOAuth:        false,
				AllowRegistration: true,
			},
		}
		if settings.StickyReview {
			result.SetCookie = g.makeSessionCookie(invite.Code, "r", "", reviewTTL)
		}
		return result
	}

	if sessionOK && (session.Kind == "p" || (settings.StickyReview && session.Kind == "r")) {
		return CheckResult{Decision: Decision{
			Mode:              ModeForm,
			Reason:            "sticky_form",
			AllowOAuth:        false,
			AllowRegistration: true,
		}}
	}

	result := CheckResult{Decision: Decision{
		Mode:              ModeOAuth,
		Reason:            "live",
		AllowOAuth:        true,
		AllowRegistration: true,
	}}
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
