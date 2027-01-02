package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicDecisionDoesNotExposeInternalPhaseName(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.SaveInvite("SAME03", true, false)
	gate := NewGate(store, "secret", "_vs", false, nil)
	server := NewServer(BootstrapConfig{
		AdminToken: "admin-secret",
		CookieName: "_vs",
	}, store, gate)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(
		http.MethodGet,
		"/v1/decide?invite=SAME03",
		nil,
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", recorder.Code)
	}
	body := recorder.Body.String()
	if strings.Contains(strings.ToLower(body), "review") {
		t.Fatalf("public response leaked internal review state: %s", body)
	}
	var response PublicDecision
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Pass || response.Allow.OAuth || !response.Allow.Form {
		t.Fatalf("unexpected decision: %+v", response)
	}
	if response.Code != "access_restricted" {
		t.Fatalf("unexpected code: %q", response.Code)
	}
}

func TestPublicDecisionPassAndSourceBlockedCodes(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.UpdateSettings(SettingsUpdate{
		BlockedReferers: &[]string{"blocked.example.com"},
	})
	_, _ = store.SaveInvite("PASS01", true, true)
	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{
		AdminToken: "admin-secret",
		CookieName: "_ga",
	}, store, gate)

	passRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(passRec, httptest.NewRequest(
		http.MethodGet,
		"/v1/decide?invite=PASS01",
		nil,
	))
	var passResp PublicDecision
	if err := json.Unmarshal(passRec.Body.Bytes(), &passResp); err != nil {
		t.Fatal(err)
	}
	if !passResp.OK || !passResp.Pass || passResp.Code != "allowed" {
		t.Fatalf("expected allowed pass response, got %+v", passResp)
	}
	if strings.Contains(passRec.Body.String(), "link_token") {
		t.Fatalf("decide response must not include link_token: %s", passRec.Body.String())
	}

	sIgnoredRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(sIgnoredRec, httptest.NewRequest(
		http.MethodGet,
		"/v1/decide?invite=PASS01&s=invalid-old-token",
		nil,
	))
	var sIgnoredResp PublicDecision
	if err := json.Unmarshal(sIgnoredRec.Body.Bytes(), &sIgnoredResp); err != nil {
		t.Fatal(err)
	}
	if !sIgnoredResp.OK || !sIgnoredResp.Pass || sIgnoredResp.Code != "allowed" {
		t.Fatalf("expected s param to be ignored, got %+v", sIgnoredResp)
	}
	if strings.Contains(sIgnoredRec.Body.String(), "link_token") {
		t.Fatalf("decide response must not include link_token: %s", sIgnoredRec.Body.String())
	}

	blockRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(blockRec, httptest.NewRequest(
		http.MethodGet,
		"/v1/decide?invite=PASS01&ref=https://blocked.example.com/item",
		nil,
	))
	var blockResp PublicDecision
	if err := json.Unmarshal(blockRec.Body.Bytes(), &blockResp); err != nil {
		t.Fatal(err)
	}
	if blockResp.OK || blockResp.Pass || blockResp.Code != "source_blocked" {
		t.Fatalf("expected source_blocked response, got %+v", blockResp)
	}
	if strings.Contains(strings.ToLower(blockRec.Body.String()), "review") {
		t.Fatalf("public response leaked internal review state: %s", blockRec.Body.String())
	}
}

func TestAdminRequiresToken(t *testing.T) {
	store, _ := NewStore("")
	gate := NewGate(store, "secret", "_vs", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret"}, store, gate)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(
		http.MethodGet,
		"/api/admin/state",
		nil,
	))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recorder.Code)
	}
}

func TestAssetsAndSDKRoutes(t *testing.T) {
	store, _ := NewStore("")
	gate := NewGate(store, "secret", "_vs", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret"}, store, gate)

	css := httptest.NewRecorder()
	server.Handler().ServeHTTP(css, httptest.NewRequest(http.MethodGet, "/assets/tokens.css", nil))
	if css.Code != http.StatusOK || !strings.Contains(css.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("unexpected tokens.css response: status=%d ct=%q", css.Code, css.Header().Get("Content-Type"))
	}

	sdk := httptest.NewRecorder()
	server.Handler().ServeHTTP(sdk, httptest.NewRequest(http.MethodGet, "/sdk.js", nil))
	if sdk.Code != http.StatusOK {
		t.Fatalf("unexpected sdk status: %d", sdk.Code)
	}
	body := sdk.Body.String()
	for _, token := range []string{"ReviewGuard", "LinkGate", "ReviewBlock", "InviteGate", "check", "canPass", "guard", "decide", "document.referrer", "utm_source"} {
		if !strings.Contains(body, token) {
			t.Fatalf("sdk missing %q", token)
		}
	}
	for _, removed := range []string{"link_token", "replaceState", `q.set("s"`, `p.get("s"`} {
		if strings.Contains(body, removed) {
			t.Fatalf("sdk should not contain dynamic s-param logic %q", removed)
		}
	}
}

func TestCheckAndAdminUseRelativeAssetPaths(t *testing.T) {
	store, _ := NewStore("")
	gate := NewGate(store, "secret", "_vs", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret"}, store, gate)

	check := httptest.NewRecorder()
	server.Handler().ServeHTTP(check, httptest.NewRequest(http.MethodGet, "/", nil))
	checkBody := check.Body.String()
	if check.Code != http.StatusOK ||
		!strings.Contains(checkBody, `./assets/tokens.css`) ||
		!strings.Contains(checkBody, `./sdk.js`) ||
		!strings.Contains(checkBody, `./admin/`) {
		t.Fatalf("check page is not relative-path safe: status=%d", check.Code)
	}

	oldDemo := httptest.NewRecorder()
	server.Handler().ServeHTTP(oldDemo, httptest.NewRequest(http.MethodGet, "/demo/", nil))
	if oldDemo.Code != http.StatusNotFound {
		t.Fatalf("expected /demo/ to return 404, got %d", oldDemo.Code)
	}

	admin := httptest.NewRecorder()
	server.Handler().ServeHTTP(admin, httptest.NewRequest(http.MethodGet, "/admin/", nil))
	adminBody := admin.Body.String()
	if admin.Code != http.StatusOK ||
		!strings.Contains(adminBody, `../assets/tokens.css`) ||
		!strings.Contains(adminBody, `new URL("../", location.href)`) {
		t.Fatalf("admin page is not relative-path safe: status=%d", admin.Code)
	}

	redirect := httptest.NewRecorder()
	server.Handler().ServeHTTP(redirect, httptest.NewRequest(http.MethodGet, "/admin", nil))
	if redirect.Code != http.StatusTemporaryRedirect || redirect.Header().Get("Location") != "admin/" {
		t.Fatalf("unexpected admin redirect: status=%d location=%q", redirect.Code, redirect.Header().Get("Location"))
	}

	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/assets/favicon.svg", "image/svg+xml"},
		{"/favicon.svg", "image/svg+xml"},
		{"/favicon.ico", "image/png"},
		{"/assets/logo.png", "image/png"},
		{"/assets/apple-touch-icon.png", "image/png"},
	} {
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), tc.ct) || rec.Body.Len() == 0 {
			t.Fatalf("brand asset %s failed: status=%d ct=%q len=%d", tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}
}

func TestMultiAppSameInviteCodeOverrideAndParams(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpdateSettings(SettingsUpdate{
		BlockedReferers: &[]string{"global-blocked.example"},
	})
	if _, err := store.SaveApp("app-a", "应用 A", "site-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveApp("app-b", "应用 B", "site-b"); err != nil {
		t.Fatal(err)
	}
	// app-b overrides blocked_referers only
	emptyRefs := []string{"b-only.example"}
	if _, err := store.UpdateAppPolicy("app-b", &PolicyOverride{
		BlockedReferers: &emptyRefs,
	}); err != nil {
		t.Fatal(err)
	}

	paramsA := map[string]string{"tier": "500+"}
	paramsB := map[string]string{"tier": "2000+"}
	if _, err := store.SaveInviteInApp("app-a", "PASS01", true, true, nil, &paramsA); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveInviteInApp("app-b", "PASS01", true, false, nil, &paramsB); err != nil {
		t.Fatal(err)
	}

	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)

	// app-a passes with tier=500+
	recA := httptest.NewRecorder()
	server.Handler().ServeHTTP(recA, httptest.NewRequest(http.MethodGet, "/v1/decide?app=app-a&invite=PASS01", nil))
	var respA PublicDecision
	if err := json.Unmarshal(recA.Body.Bytes(), &respA); err != nil {
		t.Fatal(err)
	}
	if !respA.Pass || respA.App != "app-a" || respA.Params["tier"] != "500+" {
		t.Fatalf("unexpected app-a response: %+v", respA)
	}

	// app-a inherits global blocked referer
	recABlock := httptest.NewRecorder()
	server.Handler().ServeHTTP(recABlock, httptest.NewRequest(http.MethodGet, "/v1/decide?app=app-a&invite=PASS01&ref=https://global-blocked.example/x", nil))
	var respABlock PublicDecision
	_ = json.Unmarshal(recABlock.Body.Bytes(), &respABlock)
	if respABlock.Code != "source_blocked" {
		t.Fatalf("expected app-a to inherit global blocked referer, got %+v", respABlock)
	}

	// app-b restricted with tier=2000+
	recB := httptest.NewRecorder()
	server.Handler().ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "/v1/decide?app=app-b&invite=PASS01", nil))
	var respB PublicDecision
	if err := json.Unmarshal(recB.Body.Bytes(), &respB); err != nil {
		t.Fatal(err)
	}
	if respB.Pass || respB.App != "app-b" || respB.Code != "access_restricted" || respB.Params["tier"] != "2000+" {
		t.Fatalf("unexpected app-b response: %+v", respB)
	}

	// app-b overrides blocked_referers so global-blocked.example does NOT trigger source_blocked
	recBGlobal := httptest.NewRecorder()
	server.Handler().ServeHTTP(recBGlobal, httptest.NewRequest(http.MethodGet, "/v1/decide?app=app-b&invite=PASS01&ref=https://global-blocked.example/x", nil))
	var respBGlobal PublicDecision
	_ = json.Unmarshal(recBGlobal.Body.Bytes(), &respBGlobal)
	if respBGlobal.Code == "source_blocked" {
		t.Fatalf("expected app-b override to replace global blocked referers, got %+v", respBGlobal)
	}

	// app-b IS blocked by its overridden rule
	recBBlock := httptest.NewRecorder()
	server.Handler().ServeHTTP(recBBlock, httptest.NewRequest(http.MethodGet, "/v1/decide?app=app-b&invite=PASS01&ref=https://b-only.example/x", nil))
	var respBBlock PublicDecision
	_ = json.Unmarshal(recBBlock.Body.Bytes(), &respBBlock)
	if respBBlock.Code != "source_blocked" {
		t.Fatalf("expected app-b override rule to block, got %+v", respBBlock)
	}
}

func TestLegacyStateMigrationToDefaultApp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	legacy := `{
  "settings": { "blocked_referers": ["spam.example"] },
  "invites": {
    "OLD01": { "code": "OLD01", "note": "legacy", "enabled": true, "live": true }
  }
}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.App(DefaultAppID); !ok {
		t.Fatal("expected default app after migration")
	}
	inv, ok := store.Invite("OLD01")
	if !ok || inv.AppID != DefaultAppID || inv.Note != "legacy" {
		t.Fatalf("legacy invite migration failed: ok=%v inv=%+v", ok, inv)
	}
}

func TestAdminAppAndInviteEndpoints(t *testing.T) {
	store, _ := NewStore("")
	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)

	post := func(url, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, url, bytes.NewBufferString(body))
		req.Header.Set("X-Admin-Token", "admin-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := post("/api/admin/apps", `{"id":"buddy","name":"Buddy","umami_site":"w1"}`); rec.Code != http.StatusOK {
		t.Fatalf("create app failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("/api/admin/invites", `{"app_id":"buddy","code":"VIP1","enabled":true,"live":true,"params":{"reward":"2000+"}}`); rec.Code != http.StatusOK {
		t.Fatalf("create invite failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify /v1/decide returns params
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/decide?app=buddy&invite=VIP1", nil))
	var resp PublicDecision
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.Pass || resp.Params["reward"] != "2000+" {
		t.Fatalf("expected VIP1 pass with reward=2000+, got %+v", resp)
	}

	// Verify create_only rejects duplicate IDs, reserved 'default', and non-ASCII IDs
	if r := post("/api/admin/apps", `{"id":"buddy","name":"Dup","create_only":true}`); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate app id with create_only, got %d %s", r.Code, r.Body.String())
	}
	if r := post("/api/admin/apps", `{"id":"default","name":"Default","create_only":true}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved default app id, got %d %s", r.Code, r.Body.String())
	}
	if r := post("/api/admin/apps", `{"id":"星屿","name":"星屿","create_only":true}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-ASCII app id, got %d %s", r.Code, r.Body.String())
	}
	if r := post("/api/admin/apps", `{"id":"---","name":"Dash","create_only":true}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for punctuation-only app id, got %d %s", r.Code, r.Body.String())
	}
	if r := post("/api/admin/apps", `{"id":"My_App-1","name":"My App","create_only":true}`); r.Code != http.StatusOK {
		t.Fatalf("expected 200 normalizing uppercase valid id, got %d %s", r.Code, r.Body.String())
	}
}

func TestAppFieldsTypedValuesAndConditions(t *testing.T) {
	store, _ := NewStore("")
	_, err := store.UpdateAppFields(DefaultAppID, []AppField{
		{Key: "points", Label: "积分", Type: FieldNumber, Op: ">="},
		{Key: "vip", Label: "VIP", Type: FieldBool, Op: "=="},
		{Key: "channel", Label: "渠道", Type: FieldString, Op: "=="},
	})
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"points": "2000", "vip": "true", "channel": "pro"}
	if _, err := store.SaveInviteInApp(DefaultAppID, "COND1", true, true, nil, &params); err != nil {
		t.Fatal(err)
	}
	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)

	// No condition query params -> skips condition check, returns typed Values
	r1 := httptest.NewRecorder()
	server.Handler().ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/v1/decide?invite=COND1", nil))
	var d1 PublicDecision
	if err := json.Unmarshal(r1.Body.Bytes(), &d1); err != nil {
		t.Fatal(err)
	}
	if !d1.Pass || d1.Values["points"] != float64(2000) || d1.Values["vip"] != true || d1.Values["channel"] != "pro" {
		t.Fatalf("unexpected typed values: %+v", d1)
	}

	// Satisfying all conditions -> pass
	r2 := httptest.NewRecorder()
	server.Handler().ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/v1/decide?invite=COND1&points=2500&vip=true&channel=pro", nil))
	var d2 PublicDecision
	_ = json.Unmarshal(r2.Body.Bytes(), &d2)
	if !d2.Pass || d2.Code != "allowed" {
		t.Fatalf("expected condition pass, got %+v", d2)
	}

	// Failing numeric condition -> condition_failed
	r3 := httptest.NewRecorder()
	server.Handler().ServeHTTP(r3, httptest.NewRequest(http.MethodGet, "/v1/decide?invite=COND1&points=500", nil))
	var d3 PublicDecision
	_ = json.Unmarshal(r3.Body.Bytes(), &d3)
	if d3.Pass || d3.Code != "condition_failed" {
		t.Fatalf("expected condition_failed for points=500, got %+v", d3)
	}

	// Failing bool condition -> condition_failed
	r4 := httptest.NewRecorder()
	server.Handler().ServeHTTP(r4, httptest.NewRequest(http.MethodGet, "/v1/decide?invite=COND1&vip=false", nil))
	var d4 PublicDecision
	_ = json.Unmarshal(r4.Body.Bytes(), &d4)
	if d4.Pass || d4.Code != "condition_failed" {
		t.Fatalf("expected condition_failed for vip=false, got %+v", d4)
	}

	// Failing string condition -> condition_failed
	r5 := httptest.NewRecorder()
	server.Handler().ServeHTTP(r5, httptest.NewRequest(http.MethodGet, "/v1/decide?invite=COND1&channel=free", nil))
	var d5 PublicDecision
	_ = json.Unmarshal(r5.Body.Bytes(), &d5)
	if d5.Pass || d5.Code != "condition_failed" {
		t.Fatalf("expected condition_failed for channel=free, got %+v", d5)
	}
}

func TestDeviceLockAndWebhookValidation(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(BootstrapConfig{
		AdminToken:    "tok",
		CookieSecret:  "sec",
		CookieName:    "_vs",
		AllowedOrigins: []string{"*"},
	}, store, NewGate(store, "sec", "_vs", false, nil))
	h := server.Handler()
	req := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	// 1. Invalid webhook_url rejected
	if rec := req(http.MethodPost, "/api/admin/apps", `{"id":"starisle","name":"StarIsle","webhook_url":"ftp://bad"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid webhook_url, got %d", rec.Code)
	}
	// Valid app masks webhook_secret
	recApp := req(http.MethodPost, "/api/admin/apps", `{"id":"starisle","name":"StarIsle","webhook_url":"http://127.0.0.1:9/hook","webhook_secret":"top-secret"}`)
	if recApp.Code != http.StatusOK || strings.Contains(recApp.Body.String(), "top-secret") {
		t.Fatalf("expected secret masked, got %d %s", recApp.Code, recApp.Body.String())
	}

	// 2. Closed invite permanently locks device; open invite stays locked
	req(http.MethodPost, "/api/admin/invites", `{"app_id":"starisle","code":"CLOSED1","enabled":true,"live":false}`)
	req(http.MethodPost, "/api/admin/invites", `{"app_id":"starisle","code":"OPEN1","enabled":true,"live":true}`)

	r1 := httptest.NewRecorder()
	h.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/v1/decide?app=starisle&invite=CLOSED1&deviceId=aid_abc", nil))
	var d1 PublicDecision
	_ = json.Unmarshal(r1.Body.Bytes(), &d1)
	if !d1.PermanentLock || d1.Pass {
		t.Fatalf("expected permanent lock on closed invite, got %+v", d1)
	}
	if lock, ok := store.GetDeviceLock("starisle", "aid_abc", false); !ok || lock.HitCount != 1 {
		t.Fatalf("expected hit_count=1 after initial lock, got ok=%v %+v", ok, lock)
	}

	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/v1/decide?app=starisle&invite=OPEN1&deviceId=aid_abc", nil))
	var d2 PublicDecision
	_ = json.Unmarshal(r2.Body.Bytes(), &d2)
	if !d2.PermanentLock || d2.Code != "device_locked" || d2.Pass {
		t.Fatalf("expected device_locked on subsequent open invite, got %+v", d2)
	}
	if lock, ok := store.GetDeviceLock("starisle", "aid_abc", false); !ok || lock.HitCount != 2 {
		t.Fatalf("expected hit_count=2 after second visit, got ok=%v %+v", ok, lock)
	}

	// localLocked=1 must increment hit_count exactly once per request (no double-count)
	rl1 := httptest.NewRecorder()
	h.ServeHTTP(rl1, httptest.NewRequest(http.MethodGet, "/v1/decide?app=starisle&invite=OPEN1&deviceId=aid_local&localLocked=1", nil))
	var dl1 PublicDecision
	_ = json.Unmarshal(rl1.Body.Bytes(), &dl1)
	if !dl1.PermanentLock || dl1.Code != "device_locked" || dl1.Pass {
		t.Fatalf("expected device_locked on localLocked=1, got %+v", dl1)
	}
	if lock, ok := store.GetDeviceLock("starisle", "aid_local", false); !ok || lock.HitCount != 1 {
		t.Fatalf("expected hit_count=1 on first localLocked=1 request, got ok=%v %+v", ok, lock)
	}
	rl2 := httptest.NewRecorder()
	h.ServeHTTP(rl2, httptest.NewRequest(http.MethodGet, "/v1/decide?app=starisle&invite=OPEN1&deviceId=aid_local&localLocked=1", nil))
	if lock, ok := store.GetDeviceLock("starisle", "aid_local", false); !ok || lock.HitCount != 2 {
		t.Fatalf("expected hit_count=2 on second localLocked=1 request, got ok=%v %+v", ok, lock)
	}

	// 3. Unlock restores access immediately
	if un := req(http.MethodPost, "/api/admin/device-locks/unlock", `{"app_id":"starisle","device_id":"aid_abc"}`); un.Code != http.StatusOK {
		t.Fatalf("expected 200 on unlock, got %d", un.Code)
	}
	r4 := httptest.NewRecorder()
	h.ServeHTTP(r4, httptest.NewRequest(http.MethodGet, "/v1/decide?app=starisle&invite=OPEN1&deviceId=aid_abc", nil))
	var d4 PublicDecision
	_ = json.Unmarshal(r4.Body.Bytes(), &d4)
	if !d4.Pass || d4.PermanentLock {
		t.Fatalf("expected access restored after unlock, got %+v", d4)
	}

	// 5. Web-type app skips device lock recording and checks entirely
	if recWeb := req(http.MethodPost, "/api/admin/apps", `{"id":"mysite","name":"MySite","type":"web"}`); recWeb.Code != http.StatusOK {
		t.Fatalf("expected 200 creating web app, got %d %s", recWeb.Code, recWeb.Body.String())
	}
	req(http.MethodPost, "/api/admin/invites", `{"app_id":"mysite","code":"WEBCLOSED","enabled":true,"live":false}`)
	req(http.MethodPost, "/api/admin/invites", `{"app_id":"mysite","code":"WEBOPEN","enabled":true,"live":true}`)

	rw1 := httptest.NewRecorder()
	h.ServeHTTP(rw1, httptest.NewRequest(http.MethodGet, "/v1/decide?app=mysite&invite=WEBCLOSED&deviceId=browser_fp_1&localLocked=1", nil))
	var dw1 PublicDecision
	_ = json.Unmarshal(rw1.Body.Bytes(), &dw1)
	if dw1.PermanentLock || dw1.Pass {
		t.Fatalf("expected web app to skip permanent lock, got %+v", dw1)
	}
	if _, locked := store.GetDeviceLock("mysite", "browser_fp_1", false); locked {
		t.Fatalf("expected web app not to persist device lock")
	}
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, httptest.NewRequest(http.MethodGet, "/v1/decide?app=mysite&invite=WEBOPEN&deviceId=browser_fp_1", nil))
	var dw2 PublicDecision
	_ = json.Unmarshal(rw2.Body.Bytes(), &dw2)
	if !dw2.Pass {
		t.Fatalf("expected web app open invite to stay accessible, got %+v", dw2)
	}
}

type testGeoLookup map[string][2]string

func (g testGeoLookup) Lookup(ip string) (string, string) {
	v := g[ip]
	return v[0], v[1]
}

func TestAdminStateOmitsSessionsAndIncludesDeviceLocks(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.SaveAppFull("starisle", "星屿", "https://hey-yx.com/starisle", "", "")
	_, _ = store.UpdateAppType("starisle", AppTypeApp)
	_ = store.SaveSession("sess-secret-1", BrowserSession{AppID: "starisle", Invite: "A1", Kind: "review"})
	_, _ = store.RecordDeviceLock("starisle", "dev-1", "A1", "local_locked", "123.168.190.111")
	gate := NewGate(store, "secret", "_ga", false, testGeoLookup{"123.168.190.111": {"山东", "济宁"}})
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)

	req := httptest.NewRequest(http.MethodGet, "/api/admin/state", nil)
	req.Header.Set("X-Admin-Token", "admin-secret")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "browser_sessions") || strings.Contains(body, "sess-secret-1") {
		t.Fatalf("admin state should omit browser_sessions, got %s", body)
	}
	if !strings.Contains(body, "dev-1") || !strings.Contains(body, "local_locked") {
		t.Fatalf("admin state missing device lock, got %s", body)
	}
	if !strings.Contains(body, `"province":"山东"`) || !strings.Contains(body, `"city":"济宁"`) {
		t.Fatalf("admin state missing enriched device lock location, got %s", body)
	}

	reqList := httptest.NewRequest(http.MethodGet, "/api/admin/device-locks?app=starisle", nil)
	reqList.Header.Set("X-Admin-Token", "admin-secret")
	recList := httptest.NewRecorder()
	server.Handler().ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on device-locks, got %d", recList.Code)
	}
	listBody := recList.Body.String()
	if !strings.Contains(listBody, `"province":"山东"`) || !strings.Contains(listBody, `"city":"济宁"`) {
		t.Fatalf("device-locks missing enriched location, got %s", listBody)
	}
}

func TestAdminUmamiCredentialFlagsAndPartialUpdate(t *testing.T) {
	store, _ := NewStore("")
	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)
	h := server.Handler()

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(body))
		req.Header.Set("X-Admin-Token", "admin-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Set initial global policy + umami token & password
	rec := put(`{"review_ttl_hours":12,"umami":{"base_url":"https://umami.example.com/","api_token":"tok-1","username":"admin","password":"pw-1","sites":[{"name":"Buddy","website_id":"w-1","share_id":"s-1"}]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK       bool     `json:"ok"`
		Settings Settings `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Settings.Umami.APITokenSet || !resp.Settings.Umami.PasswordSet {
		t.Fatalf("expected api_token_set and password_set true, got %+v", resp.Settings.Umami)
	}
	if resp.Settings.Umami.APIToken != "" || resp.Settings.Umami.Password != "" {
		t.Fatalf("expected secrets redacted, got %+v", resp.Settings.Umami)
	}
	if resp.Settings.Umami.BaseURL != "https://umami.example.com" {
		t.Fatalf("expected trailing slash stripped, got %q", resp.Settings.Umami.BaseURL)
	}

	// Partial update of umami only keeps policy intact and preserves token/password when blank
	rec = put(`{"umami":{"base_url":"https://umami2.example.com","api_token":"","username":"admin","password":"","sites":[{"name":"Buddy","website_id":"w-1","share_id":""}]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("partial umami update failed: %d %s", rec.Code, rec.Body.String())
	}
	snap := store.Snapshot().Settings
	if snap.ReviewTTLHours != 12 {
		t.Fatalf("expected review_ttl_hours preserved as 12, got %d", snap.ReviewTTLHours)
	}
	if snap.Umami.APIToken != "tok-1" || snap.Umami.Password != "pw-1" {
		t.Fatalf("expected existing secrets preserved, got token=%q pass=%q", snap.Umami.APIToken, snap.Umami.Password)
	}
	if snap.Umami.APITokenSet || snap.Umami.PasswordSet {
		t.Fatalf("transient *_set flags must not be persisted in store")
	}

	// Explicit clear flags clear stored secrets
	rec = put(`{"umami":{"base_url":"https://umami2.example.com","clear_api_token":true,"clear_password":true,"sites":[{"name":"Buddy","website_id":"","share_id":"s-1"}]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear secrets failed: %d %s", rec.Code, rec.Body.String())
	}
	var clearedResp struct {
		OK       bool     `json:"ok"`
		Settings Settings `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &clearedResp); err != nil {
		t.Fatal(err)
	}
	if clearedResp.Settings.Umami.APITokenSet || clearedResp.Settings.Umami.PasswordSet {
		t.Fatalf("expected secrets cleared, got %+v", clearedResp.Settings.Umami)
	}
	snap = store.Snapshot().Settings
	if snap.Umami.APIToken != "" || snap.Umami.Password != "" {
		t.Fatalf("expected stored secrets empty, got token=%q pass=%q", snap.Umami.APIToken, snap.Umami.Password)
	}
}

func TestRebuildInvitesWebhook(t *testing.T) {
	hookCh := make(chan struct {
		event string
		sig   string
		body  string
	}, 4)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		hookCh <- struct {
			event string
			sig   string
			body  string
		}{r.Header.Get("X-RG-Event"), r.Header.Get("X-RG-Signature"), string(raw)}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	store, _ := NewStore("")
	_, _ = store.SaveAppFull("starisle", "星屿", "https://hey-yx.com/starisle", "", "")
	_, _ = store.UpdateAppType("starisle", AppTypeApp)
	_, _ = store.UpdateAppIntegrations("starisle", "", hookSrv.URL, "wh-secret", true)
	_, _ = store.SaveInviteInApp("starisle", "CH1", true, true, nil, nil)
	_, _ = store.SaveInviteInApp("starisle", "CH2", true, false, nil, nil)
	gate := NewGate(store, "secret", "_ga", false, nil)
	server := NewServer(BootstrapConfig{AdminToken: "admin-secret", CookieName: "_ga"}, store, gate)
	h := server.Handler()

	// Single invite rebuild
	r1 := httptest.NewRequest(http.MethodPost, "/api/admin/invites/rebuild?app=starisle&code=CH1", nil)
	r1.Header.Set("X-Admin-Token", "admin-secret")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), `"queued":1`) {
		t.Fatalf("single rebuild failed: %d %s", rec1.Code, rec1.Body.String())
	}
	ev := <-hookCh
	if ev.event != "invite.rebuild" || !strings.Contains(ev.body, `"force":true`) || !strings.Contains(ev.body, `"code":"CH1"`) || !strings.HasPrefix(ev.sig, "sha256=") {
		t.Fatalf("unexpected webhook payload: %+v", ev)
	}

	// All invites rebuild
	r2 := httptest.NewRequest(http.MethodPost, "/api/admin/invites/rebuild?app=starisle", nil)
	r2.Header.Set("X-Admin-Token", "admin-secret")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"queued":2`) {
		t.Fatalf("all rebuild failed: %d %s", rec2.Code, rec2.Body.String())
	}
	<-hookCh
	<-hookCh
}
