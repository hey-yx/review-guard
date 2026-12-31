package main

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	refererSplitPattern = regexp.MustCompile(`[,，;；\r\n]+`)
	domainRulePattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
)

func extractHost(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") && !strings.HasPrefix(value, "//") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
}

func normalizeRefererRule(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") || strings.HasPrefix(value, "//") {
		if host := extractHost(value); host != "" {
			value = host
		}
	}
	value = strings.TrimPrefix(value, "*.")
	return strings.TrimRight(value, "/")
}

func parseReferers(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range values {
		for _, part := range refererSplitPattern.Split(raw, -1) {
			rule := normalizeRefererRule(part)
			if rule == "" || seen[rule] {
				continue
			}
			seen[rule] = true
			out = append(out, rule)
		}
	}
	return out
}

func isDomainRule(rule string) bool {
	return domainRulePattern.MatchString(rule)
}

func hostMatches(host, rule string) bool {
	if host == "" || rule == "" {
		return false
	}
	return host == rule || strings.HasSuffix(host, "."+rule)
}

func ruleMatchesCandidate(rule, candidate string) bool {
	if candidate == "" {
		return false
	}
	lower := strings.ToLower(candidate)
	if isDomainRule(rule) {
		if host := extractHost(candidate); host != "" {
			return hostMatches(host, rule)
		}
	}
	return strings.Contains(lower, rule)
}

type RequestSignals struct {
	Referer      string
	ExtraReferer string
	RequestPath  string
	UserAgent    string
	OwnHost      string
}

func MatchedReferer(rules []string, signals RequestSignals) string {
	rules = parseReferers(rules)
	if len(rules) == 0 {
		return ""
	}
	ownHost := extractHost(signals.OwnHost)
	candidates := []string{}
	for _, raw := range []string{signals.Referer, signals.ExtraReferer} {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		host := extractHost(value)
		if ownHost != "" && host == ownHost {
			continue
		}
		candidates = append(candidates, value)
	}
	if parsed, err := url.Parse(signals.RequestPath); err == nil {
		query := parsed.Query()
		for _, key := range []string{"utm_source", "utm_medium", "utm_campaign", "from", "source", "src", "ref", "channel", "via"} {
			candidates = append(candidates, query.Get(key))
		}
	} else if idx := strings.IndexByte(signals.RequestPath, '?'); idx >= 0 {
		query, _ := url.ParseQuery(signals.RequestPath[idx+1:])
		for _, key := range []string{"utm_source", "utm_medium", "utm_campaign", "from", "source", "src", "ref", "channel", "via"} {
			candidates = append(candidates, query.Get(key))
		}
	}
	userAgent := strings.ToLower(signals.UserAgent)
	for _, rule := range rules {
		for _, candidate := range candidates {
			if ruleMatchesCandidate(rule, candidate) {
				return rule
			}
		}
		if userAgent != "" && !isDomainRule(rule) && strings.Contains(userAgent, rule) {
			return rule
		}
	}
	return ""
}
