package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSameLinkChangesFromFormToOAuth(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveInvite("SAME01", true, false); err != nil {
		t.Fatal(err)
	}
	gate := NewGate(store, "secret", "_vs", false, nil)

	review := gate.Check(CheckInput{InviteCode: "SAME01"})
	if review.Decision.AllowOAuth || review.Decision.Mode != ModeForm {
		t.Fatalf("review visit should be form only: %+v", review.Decision)
	}
	if review.SetCookie == nil {
		t.Fatal("review visit should issue a short-lived cookie")
	}

	if _, err := store.SaveInvite("SAME01", true, true); err != nil {
		t.Fatal(err)
	}
	sameBrowser := gate.Check(CheckInput{
		InviteCode:  "SAME01",
		CookieValue: review.SetCookie.Value,
	})
	if sameBrowser.Decision.AllowOAuth {
		t.Fatal("same browser should keep the form during the sticky grace period")
	}
	normalUser := gate.Check(CheckInput{InviteCode: "SAME01"})
	if !normalUser.Decision.AllowOAuth || normalUser.Decision.Mode != ModeOAuth {
		t.Fatalf("fresh visitor should receive OAuth: %+v", normalUser.Decision)
	}
}

func TestBlockedSourceAndRegionIssueNoOAuth(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpdateSettings(SettingsUpdate{
		BlockedReferers: &[]string{"tasks.example.com"},
	})
	_, _ = store.SaveInvite("SAME02", true, true)
	gate := NewGate(store, "secret", "_vs", false, nil)

	result := gate.Check(CheckInput{
		InviteCode: "SAME02",
		Signals: RequestSignals{
			Referer: "https://tasks.example.com/job/1",
		},
	})
	if result.Decision.AllowOAuth || result.Decision.Mode != ModeBlocked {
		t.Fatalf("blocked source should not receive OAuth: %+v", result.Decision)
	}

	_, _ = store.UpdateSettings(SettingsUpdate{
		BlockedReferers:  &[]string{},
		BlockedRegions:   &[]string{"杭州"},
		FailClosedRegion: boolPointer(false),
	})
	region := gate.Check(CheckInput{
		InviteCode: "SAME02",
		Province:   "浙江省",
		City:       "杭州市",
	})
	if region.Decision.AllowOAuth {
		t.Fatal("blocked city should not receive OAuth")
	}
}

func TestDynamicTokenBindsFirstVisitState(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.UpdateSettings(SettingsUpdate{
		DynamicLinks:        boolPointer(true),
		DynamicLinkTTLHours: intPointer(24),
	})
	_, _ = store.SaveInvite("DYN01", true, false)
	gate := NewGate(store, "secret", "_vs", false, nil)

	review := gate.Check(CheckInput{InviteCode: "DYN01"})
	if review.LinkToken == "" || review.Decision.AllowOAuth {
		t.Fatalf("review visit should issue a form token: %+v", review)
	}
	_, _ = store.SaveInvite("DYN01", true, true)
	sameLink := gate.Check(CheckInput{
		InviteCode: "DYN01",
		LinkToken:  review.LinkToken,
	})
	if sameLink.Decision.AllowOAuth || sameLink.LinkToken != "" {
		t.Fatalf("existing form token must remain form after activation: %+v", sameLink)
	}
	normalUser := gate.Check(CheckInput{InviteCode: "DYN01"})
	if !normalUser.Decision.AllowOAuth || normalUser.LinkToken == "" {
		t.Fatalf("new visitor should receive a live token: %+v", normalUser)
	}
	revisit := gate.Check(CheckInput{InviteCode: "DYN01", LinkToken: normalUser.LinkToken})
	if !revisit.Decision.AllowOAuth || revisit.LinkToken != "" {
		t.Fatalf("valid live token must be reused without rotation: %+v", revisit)
	}
}

func TestInvalidAndExpiredSuffixAlwaysShowForm(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.SaveInvite("SAFE01", true, true)
	gate := NewGate(store, "secret", "_ga", false, nil)

	wrong := gate.Check(CheckInput{InviteCode: "SAFE01", LinkToken: "not-a-valid-token"})
	if wrong.Decision.AllowOAuth || wrong.Decision.Mode != ModeForm {
		t.Fatalf("invalid suffix must show form when live: %+v", wrong.Decision)
	}
	if wrong.LinkToken == "" {
		t.Fatal("invalid suffix should receive a replacement form suffix")
	}
	replacement := gate.Check(CheckInput{InviteCode: "SAFE01", LinkToken: wrong.LinkToken})
	if replacement.Decision.AllowOAuth {
		t.Fatalf("replacement suffix must remain a form suffix: %+v", replacement.Decision)
	}

	expired := gate.sign(cookiePayload{
		Code:    "SAFE01",
		Kind:    "l",
		Mode:    "o",
		Expires: time.Now().Add(-time.Minute).Unix(),
	})
	expiredResult := gate.Check(CheckInput{InviteCode: "SAFE01", LinkToken: expired})
	if expiredResult.Decision.AllowOAuth || expiredResult.Decision.Mode != ModeForm {
		t.Fatalf("expired suffix must show form when live: %+v", expiredResult.Decision)
	}
}

func TestClosedInviteCookieLooksNormalAndSticks(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.SaveInvite("STICK1", true, false)
	gate := NewGate(store, "secret", "_ga", false, nil)

	closed := gate.Check(CheckInput{InviteCode: "STICK1"})
	if closed.SetCookie == nil {
		t.Fatal("closed invite should write a long-lived cookie")
	}
	if closed.SetCookie.Name != "_ga" || closed.SetCookie.MaxAge < 364*24*3600 {
		t.Fatalf("unexpected closed cookie: name=%q max-age=%d", closed.SetCookie.Name, closed.SetCookie.MaxAge)
	}
	if !regexp.MustCompile(`^GA1\.2\.[0-9]{10}\.[0-9]{10}$`).MatchString(closed.SetCookie.Value) {
		t.Fatalf("cookie value does not look like a normal analytics cookie: %q", closed.SetCookie.Value)
	}
	if strings.Contains(closed.SetCookie.Value, "STICK1") {
		t.Fatal("cookie must not expose the invite code")
	}

	_, _ = store.SaveInvite("STICK1", true, true)
	sticky := gate.Check(CheckInput{
		InviteCode:  "STICK1",
		CookieValue: closed.SetCookie.Value,
	})
	if sticky.Decision.AllowOAuth || sticky.Decision.Mode != ModeForm {
		t.Fatalf("closed-period cookie must keep the normal page after opening: %+v", sticky.Decision)
	}
	fresh := gate.Check(CheckInput{InviteCode: "STICK1"})
	if !fresh.Decision.AllowOAuth {
		t.Fatalf("fresh public visit should enter OAuth: %+v", fresh.Decision)
	}
}

func TestClosedCookieCanBeDisabled(t *testing.T) {
	store, _ := NewStore("")
	_, _ = store.UpdateSettings(SettingsUpdate{ClosedCookieEnabled: boolPointer(false)})
	_, _ = store.SaveInvite("CLOSED0", true, false)
	gate := NewGate(store, "secret", "_ga", false, nil)
	result := gate.Check(CheckInput{InviteCode: "CLOSED0"})
	if result.SetCookie != nil {
		t.Fatal("closed cookie should be optional")
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func intPointer(value int) *int {
	return &value
}
