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

	defaultTencentIPURL = "https://apis.map.tencent.com/ws/location/v1/ip"
	geoCacheTTL         = 24 * time.Hour
	geoNegativeCacheTTL = 5 * time.Minute
	geoCacheMaxSize     = 4096
)

type GeoLookup interface {
	Lookup(ipRaw string) (string, string)
}

func effectiveGeoKey(cfg BootstrapConfig, settings Settings) string {
	tencent := strings.TrimSpace(settings.TencentIPAPIKey)
	if tencent == "" {
		tencent = strings.TrimSpace(cfg.TencentIPAPIKey)
	}
	return tencent
}

type geoCacheEntry struct {
	province string
	city     string
	expires  time.Time
}

type GeoResolver struct {
	xdb            *XDBReader
	client         *http.Client
	tencentBaseURL string

	mu         sync.RWMutex
	tencentKey string
	cache      map[string]geoCacheEntry
}

func NewGeoResolver(xdb *XDBReader, tencentKey string) *GeoResolver {
	return &GeoResolver{
		xdb:            xdb,
		client:         &http.Client{Timeout: 2500 * time.Millisecond},
		tencentBaseURL: defaultTencentIPURL,
		tencentKey:     strings.TrimSpace(tencentKey),
		cache:          map[string]geoCacheEntry{},
	}
}

func (r *GeoResolver) SetAPIKey(tencentKey string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tencent := strings.TrimSpace(tencentKey)
	if tencent != r.tencentKey {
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

	// 优先使用已配置的腾讯位置服务 IP 接口，内置离线库仅作低优先级兜底
	if isPublicIP(ipClean) {
		now := time.Now()
		r.mu.RLock()
		tencentKey := r.tencentKey
		cached, ok := r.cache[ipClean]
		r.mu.RUnlock()

		if tencentKey != "" {
			if ok && cached.expires.After(now) {
				if cached.province != "" || cached.city != "" {
					return cached.province, cached.city
				}
			} else {
				province, city := r.queryTencent(ipClean, tencentKey)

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

				if province != "" || city != "" {
					return province, city
				}
			}
		}
	}

	if r.xdb != nil {
		if province, city := r.xdb.Lookup(ipClean); province != "" || city != "" {
			return province, city
		}
	}
	return "", ""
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

func fillMunicipalityCity(province, city string) (string, string) {
	if city == "" && (province == "北京市" || province == "上海市" || province == "天津市" || province == "重庆市") {
		return province, province
	}
	return province, city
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
	mu      sync.Mutex
	file    *os.File
	vector  []byte
	version uint16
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
	return &XDBReader{
		file:    file,
		vector:  vector,
		version: binary.LittleEndian.Uint16(header[0:2]),
	}, nil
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
		province, city := parseXDBRegion(string(data), x.version)
		return province, city
	}
	return "", ""
}

func parseXDBRegion(raw string, version uint16) (string, string) {
	parts := strings.Split(strings.TrimSpace(raw), "|")
	if len(parts) < 4 {
		return "", ""
	}
	// ip2region v3: 国家|省份|城市|ISP|ISO国家码
	// ip2region v2: 国家|区域|省份|城市|ISP
	var province, city string
	if version >= 3 {
		country := strings.TrimSpace(parts[0])
		province = strings.TrimSpace(parts[1])
		city = strings.TrimSpace(parts[2])
		if strings.EqualFold(country, "Reserved") || strings.EqualFold(province, "Reserved") || strings.EqualFold(city, "Reserved") {
			return "", ""
		}
	} else {
		province = strings.TrimSpace(parts[2])
		city = strings.TrimSpace(parts[3])
	}
	if province == "0" {
		province = ""
	}
	if city == "0" {
		city = ""
	}
	return normalizeRegion(province), normalizeRegion(city)
}

func (x *XDBReader) readAt(offset int64, size int) ([]byte, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	buf := make([]byte, size)
	_, err := x.file.ReadAt(buf, offset)
	return buf, err
}
