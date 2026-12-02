package groupdns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSyncCloudflareReconcilesMultiIP(t *testing.T) {
	var created []string
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rec-keep", "content": "1.1.1.1"},
					{"id": "rec-drop", "content": "2.2.2.2"},
				},
			})
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			created = append(created, body["content"].(string))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case http.MethodDelete:
			parts := strings.Split(r.URL.Path, "/")
			deleted = append(deleted, parts[len(parts)-1])
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		}
	}))
	defer srv.Close()

	cfg := Config{
		Enabled:    true,
		Provider:   "cloudflare",
		RecordName: "entry.example.com",
		ZoneID:     "zone123",
		Token:      "tok123",
		Endpoint:   srv.URL,
		IPv4:       true,
		TTL:        60,
	}
	if err := Sync(context.Background(), cfg, []string{"1.1.1.1", "3.3.3.3"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(created) != 1 || created[0] != "3.3.3.3" {
		t.Fatalf("unexpected created: %+v", created)
	}
	if len(deleted) != 1 || deleted[0] != "rec-drop" {
		t.Fatalf("unexpected deleted: %+v", deleted)
	}
}

func TestSyncDNSPodReconcilesMultiIP(t *testing.T) {
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		act := r.Header.Get("X-TC-Action")
		actions = append(actions, act)
		w.Header().Set("Content-Type", "application/json")
		switch act {
		case "DescribeRecordList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordList": []map[string]any{
						{"RecordId": 101, "Value": "10.0.0.1"},
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{}})
		}
	}))
	defer srv.Close()

	cfg := Config{
		Enabled:    true,
		Provider:   "dnspod",
		RecordName: "entry.example.com",
		Domain:     "example.com",
		SecretID:   "sid",
		SecretKey:  "skey",
		Endpoint:   srv.URL,
		IPv4:       true,
		TTL:        60,
	}
	if err := Sync(context.Background(), cfg, []string{"10.0.0.2"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(actions) != 3 || actions[0] != "DescribeRecordList" || actions[1] != "CreateRecord" || actions[2] != "DeleteRecord" {
		t.Fatalf("unexpected actions: %+v", actions)
	}
}

func TestSyncHuaweiCloudAndWebhook(t *testing.T) {
	var hwPut []string
	hw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"recordsets": []map[string]any{
					{"id": "rs-1", "name": "entry.example.com.", "type": "A", "records": []string{"1.1.1.1"}},
				},
			})
		case http.MethodPut:
			var body struct {
				Records []string `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			hwPut = body.Records
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "rs-1"})
		}
	}))
	defer hw.Close()

	cfg := Config{
		Enabled:    true,
		Provider:   "huaweicloud",
		RecordName: "entry.example.com",
		ZoneID:     "hwz1",
		SecretID:   "ak",
		SecretKey:  "sk",
		Endpoint:   hw.URL,
		IPv4:       true,
		TTL:        60,
	}
	if err := Sync(context.Background(), cfg, []string{"1.1.1.1", "4.4.4.4"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(hwPut) != 2 || hwPut[0] != "1.1.1.1" || hwPut[1] != "4.4.4.4" {
		t.Fatalf("unexpected huawei records: %+v", hwPut)
	}

	var gotWebhook bool
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotWebhook = r.Header.Get("Authorization") == "Bearer hooktok"
		w.WriteHeader(http.StatusOK)
	}))
	defer wh.Close()
	if err := Sync(context.Background(), Config{
		Enabled:    true,
		Provider:   "webhook",
		RecordName: "entry.example.com",
		WebhookURL: wh.URL,
		Token:      "hooktok",
		IPv4:       true,
		TTL:        60,
	}, []string{"5.5.5.5"}, nil); err != nil {
		t.Fatal(err)
	}
	if !gotWebhook {
		t.Fatal("webhook auth header missing")
	}
}
