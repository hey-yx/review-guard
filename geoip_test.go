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
	if province != "浙江" || city != "杭州" {
		t.Fatalf("expected 浙江/杭州 for 223.5.5.5, got %q/%q", province, city)
	}
	if p, c := reader.Lookup("127.0.0.1"); p != "" || c != "" {
		t.Fatalf("expected empty for reserved loopback IP, got %q/%q", p, c)
	}
}

func TestParseXDBRegionVersions(t *testing.T) {
	cases := []struct {
		raw      string
		version  uint16
		wantProv string
		wantCity string
	}{
		{"中国|山东省|济宁市|电信|CN", 3, "山东", "济宁"},
		{"中国|上海市|上海市|电信|CN", 3, "上海", "上海"},
		{"中国|香港特别行政区|0|香港宽频|CN", 3, "香港", ""},
		{"Reserved|Reserved|Reserved|0|0", 3, "", ""},
		{"United States|California|Mountain View|Google LLC|US", 3, "California", "Mountain View"},
		{"中国|0|浙江省|杭州市|电信", 2, "浙江", "杭州"},
		{"中国|0|0|0|内网IP", 2, "", ""},
	}
	for _, tc := range cases {
		prov, city := parseXDBRegion(tc.raw, tc.version)
		if prov != tc.wantProv || city != tc.wantCity {
			t.Fatalf("parseXDBRegion(%q, v%d) = (%q, %q), want (%q, %q)", tc.raw, tc.version, prov, city, tc.wantProv, tc.wantCity)
		}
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

func TestGeoResolverPrefersOnlineOverXDB(t *testing.T) {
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
	if pro != "广东" || city != "深圳" {
		t.Fatalf("expected online result 广东/深圳 to override XDB, got %q/%q", pro, city)
	}
	if onlineHits.Load() != 1 {
		t.Fatalf("expected 1 online call when key is configured, got %d", onlineHits.Load())
	}
}

func TestGeoResolverFallsBackToXDBWhenOnlineFails(t *testing.T) {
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
		_, _ = w.Write([]byte(`{"status":"0","info":"LIMIT"}`))
	}))
	defer srv.Close()

	resolver := NewGeoResolver(xdb, "amap-key", "")
	resolver.amapBaseURL = srv.URL

	pro, city := resolver.Lookup("223.5.5.5")
	if pro != "浙江" || city != "杭州" {
		t.Fatalf("expected XDB fallback 浙江/杭州, got %q/%q", pro, city)
	}
	pro2, city2 := resolver.Lookup("223.5.5.5")
	if pro2 != "浙江" || city2 != "杭州" {
		t.Fatalf("expected XDB fallback 浙江/杭州 on negative-cached retry, got %q/%q", pro2, city2)
	}
	if onlineHits.Load() != 1 {
		t.Fatalf("expected negative cache to keep online calls at 1, got %d", onlineHits.Load())
	}
}
