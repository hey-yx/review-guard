package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUmamiReferersUseTokenAndReturnItems(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer token-1" {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`[{"x":"tasks.example.com","y":12},{"x":"mobile.example.com","y":"3"}]`))
	}))
	defer server.Close()

	client := NewUmamiClient()
	result, err := client.FetchReferers(context.Background(), UmamiConfig{
		BaseURL:   server.URL,
		APIToken:  "token-1",
		WebsiteID: "site-1",
	}, "7d", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 2 || result.Items[0].Count != 12 || result.Items[1].Count != 3 {
		t.Fatalf("unexpected referer result: %+v", result.Items)
	}
}

func TestUmamiOverviewAggregatesSitesSeriesAndReferers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer token-1" {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		p := request.URL.Path
		switch {
		case strings.HasSuffix(p, "/site-a/stats"):
			_, _ = writer.Write([]byte(`{"pageviews":100,"visitors":40,"visits":50,"bounces":10,"totaltime":1200}`))
		case strings.HasSuffix(p, "/site-b/stats"):
			_, _ = writer.Write([]byte(`{"pageviews":25,"visitors":12,"visits":15,"bounces":5,"totaltime":300}`))
		case strings.HasSuffix(p, "/site-a/pageviews"):
			_, _ = writer.Write([]byte(`{"pageviews":[{"x":"2027-01-01T00:00:00Z","y":60},{"x":"2027-01-02T00:00:00Z","y":40}],"sessions":[{"x":"2027-01-01T00:00:00Z","y":25},{"x":"2027-01-02T00:00:00Z","y":15}]}`))
		case strings.HasSuffix(p, "/site-b/pageviews"):
			_, _ = writer.Write([]byte(`{"pageviews":[{"x":"2027-01-01T00:00:00Z","y":10},{"x":"2027-01-02T00:00:00Z","y":15}],"sessions":[{"x":"2027-01-01T00:00:00Z","y":5},{"x":"2027-01-02T00:00:00Z","y":7}]}`))
		case strings.HasSuffix(p, "/site-a/metrics"):
			_, _ = writer.Write([]byte(`[{"x":"a.example.com","y":8}]`))
		case strings.HasSuffix(p, "/site-b/metrics"):
			_, _ = writer.Write([]byte(`[{"x":"a.example.com","y":2},{"x":"b.example.com","y":4}]`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	cfg := UmamiConfig{
		BaseURL:  server.URL,
		APIToken: "token-1",
		Sites: []UmamiSite{
			{Name: "Site A", WebsiteID: "site-a"},
			{Name: "Site B", WebsiteID: "site-b"},
		},
	}
	client := NewUmamiClient()
	ov, err := client.FetchOverview(context.Background(), cfg, "all", "7d", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Totals.Pageviews != 125 || ov.Totals.Visitors != 52 || ov.Totals.Visits != 65 {
		t.Fatalf("unexpected totals: %+v", ov.Totals)
	}
	if len(ov.Sites) != 2 || ov.Sites[0].WebsiteID != "site-a" || ov.Sites[1].WebsiteID != "site-b" {
		t.Fatalf("unexpected sites: %+v", ov.Sites)
	}
	if len(ov.Series) != 2 || ov.Series[0].Pageviews != 70 || ov.Series[0].Visitors != 30 {
		t.Fatalf("unexpected series: %+v", ov.Series)
	}
	if len(ov.Referers) != 2 || ov.Referers[0].Referer != "a.example.com" || ov.Referers[0].Count != 10 {
		t.Fatalf("unexpected referers: %+v", ov.Referers)
	}

	single, err := client.FetchOverview(context.Background(), cfg, "site-b", "24h", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if single.Unit != "hour" || single.Totals.Pageviews != 25 || len(single.Sites) != 2 {
		t.Fatalf("unexpected single-site overview: %+v", single)
	}
}
