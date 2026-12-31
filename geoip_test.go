package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

func TestXDBReader(t *testing.T) {
	path := "../account-oauth-hub/core/data/ip2region_v4.xdb"
	if _, err := os.Stat(path); err != nil {
		t.Skip("ip2region database is not available")
	}
	reader, err := OpenXDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	province, city := reader.Lookup("223.5.5.5")
	if province == "" && city == "" {
		t.Fatalf("expected a location for public IPv4, got %q/%q", province, city)
	}
}

func TestGeoResolverAmapFallbackAndCache(t *testing.T) {
	var hits atomic.Int32
	amapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"1","province":"北京市","city":[]}`))
	}))
	defer amapSrv.Close()

	resolver := NewGeoResolver(nil, "amap-key", "")
	resolver.amapBaseURL = amapSrv.URL

	pro, city := resolver.Lookup("240e:3b0:1234::1")
	if pro != "北京" || city != "北京" {
		t.Fatalf("expected 北京/北京, got %q/%q", pro, city)
	}
	pro2, city2 := resolver.Lookup("240e:3b0:1234::1")
	if pro2 != "北京" || city2 != "北京" {
		t.Fatalf("expected cached 北京/北京, got %q/%q", pro2, city2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream call due to cache, got %d", hits.Load())
	}
}

func TestGeoResolverTencentFallbackAndPrivateIPSkip(t *testing.T) {
	var amapHits, tencentHits atomic.Int32
	amapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		amapHits.Add(1)
		_, _ = w.Write([]byte(`{"status":"0","info":"ERROR"}`))
	}))
	defer amapSrv.Close()

	tencentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tencentHits.Add(1)
		_, _ = w.Write([]byte(`{"status":0,"result":{"ad_info":{"province":"浙江省","city":"杭州市"}}}`))
	}))
	defer tencentSrv.Close()

	resolver := NewGeoResolver(nil, "amap-key", "tencent-key")
	resolver.amapBaseURL = amapSrv.URL
	resolver.tencentBaseURL = tencentSrv.URL

	if pro, city := resolver.Lookup("127.0.0.1"); pro != "" || city != "" {
		t.Fatalf("expected empty for loopback, got %q/%q", pro, city)
	}
	if amapHits.Load() != 0 || tencentHits.Load() != 0 {
		t.Fatalf("private/loopback IP must not call upstream")
	}

	pro, city := resolver.Lookup("2409:8a20:1::1")
	if pro != "浙江" || city != "杭州" {
		t.Fatalf("expected 浙江/杭州 from tencent fallback, got %q/%q", pro, city)
	}
	if amapHits.Load() != 1 || tencentHits.Load() != 1 {
		t.Fatalf("expected amap=1 tencent=1, got %d/%d", amapHits.Load(), tencentHits.Load())
	}
}

func TestGeoResolverPrefersXDBOverOnline(t *testing.T) {
	path := "../account-oauth-hub/core/data/ip2region_v4.xdb"
	if _, err := os.Stat(path); err != nil {
		t.Skip("ip2region database is not available")
	}
	xdb, err := OpenXDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer xdb.Close()

	var onlineHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		onlineHits.Add(1)
		_, _ = w.Write([]byte(`{"status":"1","province":"广东省","city":"深圳市"}`))
	}))
	defer srv.Close()

	resolver := NewGeoResolver(xdb, "amap-key", "")
	resolver.amapBaseURL = srv.URL

	pro, city := resolver.Lookup("223.5.5.5")
	if pro == "" && city == "" {
		t.Fatalf("expected XDB hit for 223.5.5.5")
	}
	if onlineHits.Load() != 0 {
		t.Fatalf("expected 0 online calls when XDB hits, got %d", onlineHits.Load())
	}
}
