package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	xdbHeaderSize       = 256
	xdbVectorIndexSize  = 256 * 256 * 8
	xdbSegmentIndexSize = 14

	defaultAmapIPURL    = "https://restapi.amap.com/v3/ip"
	defaultTencentIPURL = "https://apis.map.tencent.com/ws/location/v1/ip"
	geoCacheTTL         = 24 * time.Hour
	geoNegativeCacheTTL = 5 * time.Minute
	geoCacheMaxSize     = 4096
)

type GeoLookup interface {
	Lookup(ipRaw string) (string, string)
}

func effectiveGeoKeys(cfg BootstrapConfig, settings Settings) (string, string) {
	amap := strings.TrimSpace(settings.AmapIPAPIKey)
	if amap == "" {
		amap = strings.TrimSpace(cfg.AmapIPAPIKey)
	}
	tencent := strings.TrimSpace(settings.TencentIPAPIKey)
	if tencent == "" {
		tencent = strings.TrimSpace(cfg.TencentIPAPIKey)
	}
	return amap, tencent
}

type geoCacheEntry struct {
	province string
	city     string
	expires  time.Time
}

type GeoResolver struct {
	xdb            *XDBReader
	client         *http.Client
	amapBaseURL    string
	tencentBaseURL string

	mu         sync.RWMutex
	amapKey    string
	tencentKey string
	cache      map[string]geoCacheEntry
}

func NewGeoResolver(xdb *XDBReader, amapKey, tencentKey string) *GeoResolver {
	return &GeoResolver{
		xdb:            xdb,
		client:         &http.Client{Timeout: 2500 * time.Millisecond},
		amapBaseURL:    defaultAmapIPURL,
		tencentBaseURL: defaultTencentIPURL,
		amapKey:        strings.TrimSpace(amapKey),
		tencentKey:     strings.TrimSpace(tencentKey),
		cache:          map[string]geoCacheEntry{},
	}
}

func (r *GeoResolver) SetAPIKeys(amapKey, tencentKey string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	amap := strings.TrimSpace(amapKey)
	tencent := strings.TrimSpace(tencentKey)
	if amap != r.amapKey || tencent != r.tencentKey {
		r.amapKey = amap
		r.tencentKey = tencent
		r.cache = map[string]geoCacheEntry{}
	}
}

func (r *GeoResolver) Lookup(ipRaw string) (string, string) {
	if r == nil {
		return "", ""
	}
	ipClean := strings.TrimSpace(ipRaw)
	if ipClean == "" {
		return "", ""
	}
	if r.xdb != nil {
		if province, city := r.xdb.Lookup(ipClean); province != "" || city != "" {
			return province, city
		}
	}
	if !isPublicIP(ipClean) {
		return "", ""
	}

	now := time.Now()
	r.mu.RLock()
	amapKey := r.amapKey
	tencentKey := r.tencentKey
	cached, ok := r.cache[ipClean]
	r.mu.RUnlock()

	if amapKey == "" && tencentKey == "" {
		return "", ""
	}
	if ok && cached.expires.After(now) {
		return cached.province, cached.city
	}

	var province, city string
	if amapKey != "" {
		province, city = r.queryAmap(ipClean, amapKey)
	}
	if province == "" && city == "" && tencentKey != "" {
		province, city = r.queryTencent(ipClean, tencentKey)
	}

	ttl := geoCacheTTL
	if province == "" && city == "" {
		ttl = geoNegativeCacheTTL
	}
	r.mu.Lock()
	if len(r.cache) >= geoCacheMaxSize {
		for k, v := range r.cache {
			if !v.expires.After(now) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= geoCacheMaxSize {
			r.cache = map[string]geoCacheEntry{}
		}
	}
	r.cache[ipClean] = geoCacheEntry{
		province: province,
		city:     city,
		expires:  now.Add(ttl),
	}
	r.mu.Unlock()
	return province, city
}

func isPublicIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func jsonStringField(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func fillMunicipalityCity(province, city string) (string, string) {
	if city == "" && (province == "北京市" || province == "上海市" || province == "天津市" || province == "重庆市") {
		return province, province
	}
	return province, city
}

func (r *GeoResolver) queryAmap(ipRaw, apiKey string) (string, string) {
	endpoint := r.amapBaseURL + "?ip=" + url.QueryEscape(ipRaw) + "&key=" + url.QueryEscape(apiKey)
	resp, err := r.client.Get(endpoint)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	var payload struct {
		Status   any `json:"status"`
		Province any `json:"province"`
		City     any `json:"city"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", ""
	}
	if jsonStringField(payload.Status) != "1" {
		return "", ""
	}
	province, city := fillMunicipalityCity(jsonStringField(payload.Province), jsonStringField(payload.City))
	return normalizeRegion(province), normalizeRegion(city)
}

func (r *GeoResolver) queryTencent(ipRaw, apiKey string) (string, string) {
	endpoint := r.tencentBaseURL + "?ip=" + url.QueryEscape(ipRaw) + "&key=" + url.QueryEscape(apiKey)
	resp, err := r.client.Get(endpoint)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	var payload struct {
		Status *int `json:"status"`
		Result struct {
			AdInfo struct {
				Province string `json:"province"`
				City     string `json:"city"`
			} `json:"ad_info"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", ""
	}
	if payload.Status == nil || *payload.Status != 0 {
		return "", ""
	}
	province, city := fillMunicipalityCity(strings.TrimSpace(payload.Result.AdInfo.Province), strings.TrimSpace(payload.Result.AdInfo.City))
	return normalizeRegion(province), normalizeRegion(city)
}

type XDBReader struct {
	mu     sync.Mutex
	file   *os.File
	vector []byte
}

func OpenXDB(path string) (*XDBReader, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	header := make([]byte, xdbHeaderSize)
	if _, err := io.ReadFull(file, header); err != nil {
		_ = file.Close()
		return nil, err
	}
	vector := make([]byte, xdbVectorIndexSize)
	if _, err := io.ReadFull(file, vector); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &XDBReader{file: file, vector: vector}, nil
}

func (x *XDBReader) Close() error {
	if x == nil || x.file == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	err := x.file.Close()
	x.file = nil
	return err
}

func (x *XDBReader) Lookup(ipRaw string) (string, string) {
	if x == nil || x.file == nil {
		return "", ""
	}
	ip := net.ParseIP(strings.TrimSpace(ipRaw)).To4()
	if ip == nil {
		return "", ""
	}
	ipInt := binary.BigEndian.Uint32(ip)
	idx := int(ipInt>>24)*256*8 + int((ipInt>>16)&0xff)*8
	start := binary.LittleEndian.Uint32(x.vector[idx : idx+4])
	end := binary.LittleEndian.Uint32(x.vector[idx+4 : idx+8])
	if start == 0 || end < start {
		return "", ""
	}
	low, high := int64(0), int64((end-start)/xdbSegmentIndexSize)
	for low <= high {
		mid := (low + high) / 2
		pos := int64(start) + mid*xdbSegmentIndexSize
		buf, err := x.readAt(pos, xdbSegmentIndexSize)
		if err != nil || len(buf) != xdbSegmentIndexSize {
			return "", ""
		}
		segmentStart := binary.LittleEndian.Uint32(buf[0:4])
		segmentEnd := binary.LittleEndian.Uint32(buf[4:8])
		dataLen := binary.LittleEndian.Uint16(buf[8:10])
		dataPtr := binary.LittleEndian.Uint32(buf[10:14])
		if ipInt < segmentStart {
			high = mid - 1
			continue
		}
		if ipInt > segmentEnd {
			low = mid + 1
			continue
		}
		if dataLen == 0 {
			return "", ""
		}
		data, err := x.readAt(int64(dataPtr), int(dataLen))
		if err != nil {
			return "", ""
		}
		parts := strings.Split(strings.TrimSpace(string(data)), "|")
		if len(parts) < 4 {
			return "", ""
		}
		province := normalizeRegion(parts[2])
		city := normalizeRegion(parts[3])
		if province == "0" {
			province = ""
		}
		if city == "0" {
			city = ""
		}
		return province, city
	}
	return "", ""
}

func (x *XDBReader) readAt(offset int64, size int) ([]byte, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	buf := make([]byte, size)
	_, err := x.file.ReadAt(buf, offset)
	return buf, err
}
