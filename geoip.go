package main

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

const (
	xdbHeaderSize       = 256
	xdbVectorIndexSize  = 256 * 256 * 8
	xdbSegmentIndexSize = 14
)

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
