package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func randomSecret() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func envFirst(names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}
	return ""
}

func loadBootstrap(path string) (BootstrapConfig, error) {
	cfg := BootstrapConfig{
		Listen:     "127.0.0.1:8090",
		DataFile:   "./data/state.json",
		CookieName: "_ga",
	}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, err
		}
	}
	if value := envFirst("REVIEW_GUARD_LISTEN", "LINK_GATE_LISTEN", "REVIEW_BLOCK_LISTEN"); value != "" {
		cfg.Listen = value
	}
	if value := envFirst("REVIEW_GUARD_DATA_FILE", "LINK_GATE_DATA_FILE", "REVIEW_BLOCK_DATA_FILE"); value != "" {
		cfg.DataFile = value
	}
	if value := envFirst("REVIEW_GUARD_ADMIN_TOKEN", "LINK_GATE_ADMIN_TOKEN", "REVIEW_BLOCK_ADMIN_TOKEN"); value != "" {
		cfg.AdminToken = value
	}
	if value := envFirst("REVIEW_GUARD_COOKIE_SECRET", "LINK_GATE_COOKIE_SECRET", "REVIEW_BLOCK_COOKIE_SECRET"); value != "" {
		cfg.CookieSecret = value
	}
	if value := envFirst("REVIEW_GUARD_XDB_PATH", "LINK_GATE_XDB_PATH", "REVIEW_BLOCK_XDB_PATH"); value != "" {
		cfg.XDBPath = value
	}
	if value := envFirst("REVIEW_GUARD_AMAP_IP_API_KEY", "LINK_GATE_AMAP_IP_API_KEY", "REVIEW_BLOCK_AMAP_IP_API_KEY"); value != "" {
		cfg.AmapIPAPIKey = value
	}
	if value := envFirst("REVIEW_GUARD_TENCENT_IP_API_KEY", "LINK_GATE_TENCENT_IP_API_KEY", "REVIEW_BLOCK_TENCENT_IP_API_KEY"); value != "" {
		cfg.TencentIPAPIKey = value
	}
	if value := envFirst("REVIEW_GUARD_COOKIE_NAME", "LINK_GATE_COOKIE_NAME", "REVIEW_BLOCK_COOKIE_NAME"); value != "" {
		cfg.CookieName = value
	}
	if value := envFirst("REVIEW_GUARD_SECURE_COOKIES", "LINK_GATE_SECURE_COOKIES", "REVIEW_BLOCK_SECURE_COOKIES"); value != "" {
		cfg.SecureCookies = strings.EqualFold(value, "true") || value == "1"
	}
	if value := envFirst("REVIEW_GUARD_TRUST_PROXY_HEADERS", "LINK_GATE_TRUST_PROXY_HEADERS", "REVIEW_BLOCK_TRUST_PROXY_HEADERS"); value != "" {
		cfg.TrustProxyHeaders = strings.EqualFold(value, "true") || value == "1"
	}
	if value := envFirst("REVIEW_GUARD_ALLOWED_ORIGINS", "LINK_GATE_ALLOWED_ORIGINS", "REVIEW_BLOCK_ALLOWED_ORIGINS"); value != "" {
		for _, origin := range strings.Split(value, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				cfg.AllowedOrigins = append(cfg.AllowedOrigins, origin)
			}
		}
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "_ga"
	}
	if cfg.CookieSecret == "" {
		cfg.CookieSecret = randomSecret()
	}
	if cfg.AdminToken == "" {
		cfg.AdminToken = randomSecret()
		log.Printf("admin token generated for this process: %s", cfg.AdminToken)
	}
	return cfg, nil
}

func main() {
	configPath := flag.String("config", "", "path to bootstrap config JSON")
	listen := flag.String("listen", "", "listen address override")
	flag.Parse()

	cfg, err := loadBootstrap(*configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatal(err)
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	store, err := NewStore(cfg.DataFile)
	if err != nil {
		log.Fatal(err)
	}
	xdb, err := OpenXDB(cfg.XDBPath)
	if err != nil {
		log.Printf("geo database unavailable, will rely on optional online providers: %v", err)
	}
	if xdb != nil {
		defer xdb.Close()
	}
	initial := store.Snapshot().Settings
	amapKey, tencentKey := effectiveGeoKeys(cfg, initial)
	geo := NewGeoResolver(xdb, amapKey, tencentKey)
	gate := NewGate(store, cfg.CookieSecret, cfg.CookieName, cfg.SecureCookies, geo)
	app := NewServer(cfg, store, gate)
	server := &http.Server{
		Addr:              cfg.Listen,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Printf("review-guard listening on %s", cfg.Listen)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}
