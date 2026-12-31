package main

import "testing"

func TestRefererDomainAndKeywordMatching(t *testing.T) {
	rules := []string{
		"https://Tasks.Example.com/path",
		"wechat-webview",
	}
	if got := MatchedReferer(rules, RequestSignals{
		Referer: "https://sub.tasks.example.com/job",
	}); got != "tasks.example.com" {
		t.Fatalf("unexpected domain match: %q", got)
	}
	if got := MatchedReferer(rules, RequestSignals{
		UserAgent: "Custom WeChat-WebView/1.0",
	}); got != "wechat-webview" {
		t.Fatalf("unexpected keyword match: %q", got)
	}
	if got := MatchedReferer(rules, RequestSignals{
		Referer: "https://tasks.example.com.other.test/job",
	}); got != "" {
		t.Fatalf("domain rule matched an unrelated suffix: %q", got)
	}
}
