package main

import (
	"os"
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
