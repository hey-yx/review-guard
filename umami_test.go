package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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
