package main

import "time"

const (
	ModeForm    = "form"
	ModeOAuth   = "oauth"
	ModeBlocked = "blocked"
)

type Settings struct {
	InviteDefaultReview bool        `json:"invite_default_review"`
	StickyReview        bool        `json:"sticky_review"`
	ReviewTTLHours      int         `json:"review_ttl_hours"`
	ClosedCookieEnabled bool        `json:"closed_cookie_enabled"`
	ClosedCookieDays    int         `json:"closed_cookie_days"`
	BlockCookieTTLHours int         `json:"block_cookie_ttl_hours"`
	DynamicLinks        bool        `json:"dynamic_links"`
	DynamicLinkTTLHours int         `json:"dynamic_link_ttl_hours"`
	BlockedRegions      []string    `json:"blocked_regions"`
	BlockedReferers     []string    `json:"blocked_referers"`
	FailClosedRegion    bool        `json:"fail_closed_region"`
	AmapIPAPIKey        string      `json:"amap_ip_api_key,omitempty"`
	TencentIPAPIKey     string      `json:"tencent_ip_api_key,omitempty"`
	AmapIPKeySet        bool        `json:"amap_ip_key_set,omitempty"`
	TencentIPKeySet     bool        `json:"tencent_ip_key_set,omitempty"`
	Umami               UmamiConfig `json:"umami"`
}

type UmamiSite struct {
	Name      string `json:"name"`
	WebsiteID string `json:"website_id"`
	ShareID   string `json:"share_id"`
}

type UmamiConfig struct {
	BaseURL   string      `json:"base_url"`
	APIToken  string      `json:"api_token"`
	Username  string      `json:"username"`
	Password  string      `json:"password"`
	WebsiteID string      `json:"website_id"`
	ShareID   string      `json:"share_id"`
	Sites     []UmamiSite `json:"sites,omitempty"`
}

type Invite struct {
	Code      string    `json:"code"`
	Note      string    `json:"note,omitempty"`
	Enabled   bool      `json:"enabled"`
	Live      bool      `json:"live"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type BrowserSession struct {
	Invite    string    `json:"invite"`
	Kind      string    `json:"kind"`
	Rule      string    `json:"rule,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type State struct {
	Settings Settings                  `json:"settings"`
	Invites  map[string]Invite         `json:"invites"`
	Sessions map[string]BrowserSession `json:"browser_sessions,omitempty"`
}

type BootstrapConfig struct {
	Listen            string   `json:"listen"`
	DataFile          string   `json:"data_file"`
	AdminToken        string   `json:"admin_token"`
	CookieSecret      string   `json:"cookie_secret"`
	CookieName        string   `json:"cookie_name"`
	SecureCookies     bool     `json:"secure_cookies"`
	TrustProxyHeaders bool     `json:"trust_proxy_headers"`
	AllowedOrigins    []string `json:"allowed_origins"`
	XDBPath           string   `json:"xdb_path"`
	AmapIPAPIKey      string   `json:"amap_ip_api_key,omitempty"`
	TencentIPAPIKey   string   `json:"tencent_ip_api_key,omitempty"`
}

type Decision struct {
	AllowOAuth        bool
	AllowRegistration bool
	Mode              string
	Reason            string
}

type PublicDecision struct {
	OK        bool   `json:"ok"`
	Pass      bool   `json:"pass"`
	Code      string `json:"code"`
	LinkToken string `json:"link_token,omitempty"`
	Allow     struct {
		OAuth        bool `json:"oauth"`
		Form         bool `json:"form"`
		Registration bool `json:"registration"`
	} `json:"allow"`
}
