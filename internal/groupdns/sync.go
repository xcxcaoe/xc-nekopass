package groupdns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

func Sync(ctx context.Context, cfg Config, ipv4s, ipv6s []string) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	v4 := uniqueSorted(ipv4s)
	v6 := uniqueSorted(ipv6s)
	switch cfg.Provider {
	case "cloudflare":
		return syncCloudflare(ctx, cfg, v4, v6)
	case "dnspod":
		return syncDNSPod(ctx, cfg, v4, v6)
	case "huaweicloud":
		return syncHuaweiCloud(ctx, cfg, v4, v6)
	case "webhook":
		return syncWebhook(ctx, cfg, v4, v6)
	default:
		return errors.New("unsupported dns provider")
	}
}

func uniqueSorted(items []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func diffSets(want []string, have map[string]string) (toAdd []string, toDelete []string) {
	wantSet := map[string]struct{}{}
	for _, w := range want {
		wantSet[w] = struct{}{}
		if _, ok := have[w]; !ok {
			toAdd = append(toAdd, w)
		}
	}
	for ip, id := range have {
		if _, ok := wantSet[ip]; !ok {
			toDelete = append(toDelete, id)
		}
	}
	return toAdd, toDelete
}

func syncCloudflare(ctx context.Context, cfg Config, v4, v6 []string) error {
	base := cfg.Endpoint
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	syncType := func(rtype string, desired []string) error {
		q := url.Values{}
		q.Set("type", rtype)
		q.Set("name", cfg.RecordName)
		q.Set("per_page", "100")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/zones/%s/dns_records?%s", base, url.PathEscape(cfg.ZoneID), q.Encode()), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		var listResp struct {
			Success bool `json:"success"`
			Errors  []struct {
				Message string `json:"message"`
			} `json:"errors"`
			Result []struct {
				ID      string `json:"id"`
				Content string `json:"content"`
			} `json:"result"`
		}
		if err := doJSON(req, &listResp); err != nil {
			return err
		}
		if !listResp.Success {
			if len(listResp.Errors) > 0 {
				return errors.New(listResp.Errors[0].Message)
			}
			return errors.New("cloudflare list records failed")
		}
		have := map[string]string{}
		var duplicates []string
		for _, rec := range listResp.Result {
			if _, exists := have[rec.Content]; exists {
				duplicates = append(duplicates, rec.ID)
				continue
			}
			have[rec.Content] = rec.ID
		}
		toAdd, toDelete := diffSets(desired, have)
		toDelete = append(toDelete, duplicates...)
		for _, ip := range toAdd {
			body, _ := json.Marshal(map[string]any{
				"type":    rtype,
				"name":    cfg.RecordName,
				"content": ip,
				"ttl":     cfg.TTL,
				"proxied": false,
			})
			addReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/zones/%s/dns_records", base, url.PathEscape(cfg.ZoneID)), bytes.NewReader(body))
			if err != nil {
				return err
			}
			addReq.Header.Set("Authorization", "Bearer "+cfg.Token)
			addReq.Header.Set("Content-Type", "application/json")
			var addResp struct {
				Success bool `json:"success"`
				Errors  []struct {
					Message string `json:"message"`
				} `json:"errors"`
			}
			if err := doJSON(addReq, &addResp); err != nil {
				return err
			}
			if !addResp.Success {
				if len(addResp.Errors) > 0 {
					return errors.New(addResp.Errors[0].Message)
				}
				return errors.New("cloudflare create record failed")
			}
		}
		for _, id := range toDelete {
			delReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/zones/%s/dns_records/%s", base, url.PathEscape(cfg.ZoneID), url.PathEscape(id)), nil)
			if err != nil {
				return err
			}
			delReq.Header.Set("Authorization", "Bearer "+cfg.Token)
			if err := doJSON(delReq, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if cfg.IPv4 {
		if err := syncType("A", v4); err != nil {
			return err
		}
	}
	if cfg.IPv6 {
		if err := syncType("AAAA", v6); err != nil {
			return err
		}
	}
	return nil
}

func subDomainOf(recordName, domain string) string {
	if recordName == domain {
		return "@"
	}
	suffix := "." + domain
	if strings.HasSuffix(recordName, suffix) {
		return strings.TrimSuffix(recordName, suffix)
	}
	return recordName
}

func syncDNSPod(ctx context.Context, cfg Config, v4, v6 []string) error {
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = "https://dnspod.tencentcloudapi.com"
	}
	sub := subDomainOf(cfg.RecordName, cfg.Domain)
	line := cfg.Line
	if line == "" {
		line = "默认"
	}
	call := func(action string, payload any, out any) error {
		body, _ := json.Marshal(payload)
		u, err := url.Parse(endpoint)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		ts := fmt.Sprintf("%d", now.Unix())
		date := now.Format("2006-01-02")
		hashedPayload := sha256Hex(body)
		canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\n", u.Host)
		signedHeaders := "content-type;host"
		canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, hashedPayload)
		credentialScope := fmt.Sprintf("%s/dnspod/tc3_request", date)
		stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%s\n%s\n%s", ts, credentialScope, sha256Hex([]byte(canonicalRequest)))
		secretDate := hmacSHA256([]byte("TC3"+cfg.SecretKey), date)
		secretService := hmacSHA256(secretDate, "dnspod")
		secretSigning := hmacSHA256(secretService, "tc3_request")
		sig := hex.EncodeToString(hmacSHA256(secretSigning, stringToSign))
		auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", cfg.SecretID, credentialScope, signedHeaders, sig)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Host", u.Host)
		req.Header.Set("X-TC-Action", action)
		req.Header.Set("X-TC-Version", "2021-03-23")
		req.Header.Set("X-TC-Timestamp", ts)
		req.Header.Set("Authorization", auth)

		var raw struct {
			Response json.RawMessage `json:"Response"`
		}
		if err := doJSON(req, &raw); err != nil {
			return err
		}
		var errWrap struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		}
		_ = json.Unmarshal(raw.Response, &errWrap)
		if errWrap.Error != nil {
			if action == "DescribeRecordList" && errWrap.Error.Code == "ResourceNotFound.NoDataOfRecord" {
				return nil
			}
			return fmt.Errorf("dnspod %s: %s", errWrap.Error.Code, errWrap.Error.Message)
		}
		if out != nil {
			return json.Unmarshal(raw.Response, out)
		}
		return nil
	}

	syncType := func(rtype string, desired []string) error {
		var listResp struct {
			RecordList []struct {
				RecordID uint64 `json:"RecordId"`
				Value    string `json:"Value"`
			} `json:"RecordList"`
		}
		err := call("DescribeRecordList", map[string]any{
			"Domain":     cfg.Domain,
			"Subdomain":  sub,
			"RecordType": rtype,
			"RecordLine": line,
			"Limit":      3000,
		}, &listResp)
		if err != nil {
			return err
		}
		have := map[string]string{}
		var duplicates []string
		for _, rec := range listResp.RecordList {
			idStr := fmt.Sprintf("%d", rec.RecordID)
			if _, ok := have[rec.Value]; ok {
				duplicates = append(duplicates, idStr)
				continue
			}
			have[rec.Value] = idStr
		}
		toAdd, toDelete := diffSets(desired, have)
		toDelete = append(toDelete, duplicates...)
		for _, ip := range toAdd {
			if err := call("CreateRecord", map[string]any{
				"Domain":     cfg.Domain,
				"SubDomain":  sub,
				"RecordType": rtype,
				"RecordLine": line,
				"Value":      ip,
				"TTL":        cfg.TTL,
			}, nil); err != nil {
				return err
			}
		}
		for _, idStr := range toDelete {
			var rid uint64
			_, _ = fmt.Sscanf(idStr, "%d", &rid)
			if err := call("DeleteRecord", map[string]any{
				"Domain":   cfg.Domain,
				"RecordId": rid,
			}, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if cfg.IPv4 {
		if err := syncType("A", v4); err != nil {
			return err
		}
	}
	if cfg.IPv6 {
		if err := syncType("AAAA", v6); err != nil {
			return err
		}
	}
	return nil
}

func syncHuaweiCloud(ctx context.Context, cfg Config, v4, v6 []string) error {
	base := cfg.Endpoint
	if base == "" {
		base = fmt.Sprintf("https://dns.%s.myhuaweicloud.com", cfg.Region)
	}
	signAndDo := func(method, reqURL string, payload any, out any) error {
		var body []byte
		if payload != nil {
			body, _ = json.Marshal(payload)
		}
		u, err := url.Parse(reqURL)
		if err != nil {
			return err
		}
		ts := time.Now().UTC().Format("20060102T150405Z")
		req, err := http.NewRequestWithContext(ctx, method, reqURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Host", u.Host)
		req.Header.Set("X-Sdk-Date", ts)

		canonicalQuery := u.RawQuery
		canonicalURI := u.Path
		if !strings.HasSuffix(canonicalURI, "/") {
			canonicalURI += "/"
		}
		canonicalHeaders := fmt.Sprintf("content-type:application/json\nhost:%s\nx-sdk-date:%s\n", u.Host, ts)
		signedHeaders := "content-type;host;x-sdk-date"
		canonicalRequest := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s", method, canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, sha256Hex(body))
		stringToSign := fmt.Sprintf("SDK-HMAC-SHA256\n%s\n%s", ts, sha256Hex([]byte(canonicalRequest)))
		sig := hex.EncodeToString(hmacSHA256([]byte(cfg.SecretKey), stringToSign))
		req.Header.Set("Authorization", fmt.Sprintf("SDK-HMAC-SHA256 Access=%s, SignedHeaders=%s, Signature=%s", cfg.SecretID, signedHeaders, sig))
		return doJSON(req, out)
	}

	fqdn := cfg.RecordName + "."
	syncType := func(rtype string, desired []string) error {
		q := url.Values{}
		q.Set("type", rtype)
		q.Set("name", fqdn)
		q.Set("search_mode", "equal")
		var listResp struct {
			Recordsets []struct {
				ID      string   `json:"id"`
				Name    string   `json:"name"`
				Type    string   `json:"type"`
				Records []string `json:"records"`
			} `json:"recordsets"`
		}
		listURL := fmt.Sprintf("%s/v2/zones/%s/recordsets?%s", base, url.PathEscape(cfg.ZoneID), q.Encode())
		if err := signAndDo(http.MethodGet, listURL, nil, &listResp); err != nil {
			return err
		}
		var matchedID string
		var current []string
		for _, rs := range listResp.Recordsets {
			if strings.EqualFold(rs.Type, rtype) && strings.EqualFold(strings.TrimSuffix(rs.Name, "."), cfg.RecordName) {
				matchedID = rs.ID
				current = rs.Records
				break
			}
		}
		if len(desired) == 0 {
			if matchedID != "" {
				delURL := fmt.Sprintf("%s/v2/zones/%s/recordsets/%s", base, url.PathEscape(cfg.ZoneID), url.PathEscape(matchedID))
				return signAndDo(http.MethodDelete, delURL, nil, nil)
			}
			return nil
		}
		if matchedID == "" {
			addURL := fmt.Sprintf("%s/v2/zones/%s/recordsets", base, url.PathEscape(cfg.ZoneID))
			return signAndDo(http.MethodPost, addURL, map[string]any{
				"name":    fqdn,
				"type":    rtype,
				"ttl":     cfg.TTL,
				"records": desired,
			}, nil)
		}
		if equalSorted(current, desired) {
			return nil
		}
		putURL := fmt.Sprintf("%s/v2/zones/%s/recordsets/%s", base, url.PathEscape(cfg.ZoneID), url.PathEscape(matchedID))
		return signAndDo(http.MethodPut, putURL, map[string]any{
			"name":    fqdn,
			"type":    rtype,
			"ttl":     cfg.TTL,
			"records": desired,
		}, nil)
	}
	if cfg.IPv4 {
		if err := syncType("A", v4); err != nil {
			return err
		}
	}
	if cfg.IPv6 {
		if err := syncType("AAAA", v6); err != nil {
			return err
		}
	}
	return nil
}

func syncWebhook(ctx context.Context, cfg Config, v4, v6 []string) error {
	body, _ := json.Marshal(map[string]any{
		"provider":    "webhook",
		"record_name": cfg.RecordName,
		"domain":      cfg.Domain,
		"ttl":         cfg.TTL,
		"ipv4":        v4,
		"ipv6":        v6,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	return doJSON(req, nil)
}

func equalSorted(a, b []string) bool {
	sa := uniqueSorted(a)
	sb := uniqueSorted(b)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func doJSON(req *http.Request, out any) error {
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(bytes.TrimSpace(body)) > 0 {
		return json.Unmarshal(body, out)
	}
	return nil
}
