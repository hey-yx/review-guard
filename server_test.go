package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
}
