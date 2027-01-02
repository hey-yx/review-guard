package main

import "time"

const (
	ModeForm     = "form"
	ModeOAuth    = "oauth"
	ModeBlocked  = "blocked"
	DefaultAppID = "default"
)

type PolicyOverride struct {
	InviteDefaultReview *bool     `json:"invite_default_review,omitempty"`
	StickyReview        *bool     `json:"sticky_review,omitempty"`
	ReviewTTLHours      *int      `json:"review_ttl_hours,omitempty"`
	ClosedCookieEnabled *bool     `json:"closed_cookie_enabled,omitempty"`
	ClosedCookieDays    *int      `json:"closed_cookie_days,omitempty"`
	BlockCookieTTLHours *int      `json:"block_cookie_ttl_hours,omitempty"`
	DynamicLinks        *bool     `json:"dynamic_links,omitempty"`
	DynamicLinkTTLHours *int      `json:"dynamic_link_ttl_hours,omitempty"`
	BlockedRegions      *[]string `json:"blocked_regions,omitempty"`
	BlockedReferers     *[]string `json:"blocked_referers,omitempty"`
	FailClosedRegion    *bool     `json:"fail_closed_region,omitempty"`
}

const (
	FieldNumber = "number"
	FieldString = "string"
	FieldBool   = "bool"
)

type AppField struct {
	Key     string `json:"key"`
	Label   string `json:"label,omitempty"`
	Type    string `json:"type"`
	Op      string `json:"op,omitempty"`
	Default string `json:"default,omitempty"`
}

const (
	AppTypeWeb = "web"
	AppTypeApp = "app"
)

type App struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	Type                string          `json:"type,omitempty"`
	BaseURL             string          `json:"base_url,omitempty"`
	LinkParam           string          `json:"link_param,omitempty"`
	UmamiSite           string          `json:"umami_site,omitempty"`
	ArtifactURLTemplate string          `json:"artifact_url_template,omitempty"`
	WebhookURL          string          `json:"webhook_url,omitempty"`
	WebhookSecret       string          `json:"webhook_secret,omitempty"`
	Fields              []AppField      `json:"fields,omitempty"`
	Policy              *PolicyOverride `json:"policy,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

type Settings struct {
	InviteDefaultReview bool              `json:"invite_default_review"`
	StickyReview        bool              `json:"sticky_review"`
	ReviewTTLHours      int               `json:"review_ttl_hours"`
	ClosedCookieEnabled bool              `json:"closed_cookie_enabled"`
	ClosedCookieDays    int               `json:"closed_cookie_days"`
	BlockCookieTTLHours int               `json:"block_cookie_ttl_hours"`
	DynamicLinks        bool              `json:"dynamic_links"`
	DynamicLinkTTLHours int               `json:"dynamic_link_ttl_hours"`
	BlockedRegions      []string          `json:"blocked_regions"`
	BlockedReferers     []string          `json:"blocked_referers"`
	BlockedRefererNotes map[string]string `json:"blocked_referer_notes,omitempty"`
	FailClosedRegion    bool              `json:"fail_closed_region"`
	AmapIPAPIKey        string            `json:"amap_ip_api_key,omitempty"`
	TencentIPAPIKey     string            `json:"tencent_ip_api_key,omitempty"`
	AmapIPKeySet        bool              `json:"amap_ip_key_set,omitempty"`
	TencentIPKeySet     bool              `json:"tencent_ip_key_set,omitempty"`
	Umami               UmamiConfig       `json:"umami"`
}

type UmamiSite struct {
	Name      string `json:"name"`
	WebsiteID string `json:"website_id"`
	ShareID   string `json:"share_id"`
}

type UmamiConfig struct {
	BaseURL       string      `json:"base_url"`
	APIToken      string      `json:"api_token"`
	APITokenSet   bool        `json:"api_token_set,omitempty"`
	Username      string      `json:"username"`
	Password      string      `json:"password"`
	PasswordSet   bool        `json:"password_set,omitempty"`
	ClearAPIToken bool        `json:"clear_api_token,omitempty"`
	ClearPassword bool        `json:"clear_password,omitempty"`
	WebsiteID     string      `json:"website_id"`
	ShareID       string      `json:"share_id"`
	Sites         []UmamiSite `json:"sites,omitempty"`
}

type Invite struct {
	AppID     string            `json:"app_id,omitempty"`
	Code      string            `json:"code"`
	Note      string            `json:"note,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
	Enabled   bool              `json:"enabled"`
	Live      bool              `json:"live"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

type BrowserSession struct {
	AppID     string    `json:"app_id,omitempty"`
	Invite    string    `json:"invite"`
	Kind      string    `json:"kind"`
	Rule      string    `json:"rule,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type DeviceLock struct {
	AppID       string    `json:"app_id"`
	DeviceID    string    `json:"device_id"`
	InviteCode  string    `json:"invite_code,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	ClientIP    string    `json:"client_ip,omitempty"`
	Province    string    `json:"province,omitempty"`
	City        string    `json:"city,omitempty"`
	HitCount    int       `json:"hit_count"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type State struct {
	Settings    Settings                  `json:"settings"`
	Apps        map[string]App            `json:"apps,omitempty"`
	Invites     map[string]Invite         `json:"invites"`
	Sessions    map[string]BrowserSession `json:"browser_sessions,omitempty"`
	DeviceLocks map[string]DeviceLock     `json:"device_locks,omitempty"`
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
	OK        bool              `json:"ok"`
	Pass      bool              `json:"pass"`
	Code      string            `json:"code"`
	App       string            `json:"app,omitempty"`
	LinkToken string            `json:"link_token,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
	Values    map[string]any    `json:"values,omitempty"`
	Allow     struct {
		OAuth        bool `json:"oauth"`
		Form         bool `json:"form"`
		Registration bool `json:"registration"`
	} `json:"allow"`
	PermanentLock bool `json:"permanent_lock,omitempty"`
}
