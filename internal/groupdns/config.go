package groupdns

import (
	"errors"
	"net/url"
	"strings"
)

type Config struct {
	Enabled        bool   `json:"enabled"`
	Provider       string `json:"provider"`
	RecordName     string `json:"record_name"`
	Domain         string `json:"domain"`
	ZoneID         string `json:"zone_id"`
	Token          string `json:"token,omitempty"`
	SecretID       string `json:"secret_id,omitempty"`
	SecretKey      string `json:"secret_key,omitempty"`
	Region         string `json:"region,omitempty"`
	Line           string `json:"line,omitempty"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	IPv4           bool   `json:"ipv4"`
	IPv6           bool   `json:"ipv6"`
	TTL            int    `json:"ttl"`
	OfflineSeconds int    `json:"offline_seconds"`
	HasToken       bool   `json:"has_token,omitempty"`
	HasSecretKey   bool   `json:"has_secret_key,omitempty"`
}

type Status struct {
	State           string   `json:"state"`
	Error           string   `json:"error,omitempty"`
	SyncedUnix      int64    `json:"synced_unix,omitempty"`
	IPv4            []string `json:"ipv4,omitempty"`
	IPv6            []string `json:"ipv6,omitempty"`
	OnlineNodes     int      `json:"online_nodes"`
	StandbyFallback bool     `json:"standby_fallback,omitempty"`
	UnhealthyNodes  int      `json:"unhealthy_nodes,omitempty"`
	ExcludedNames   []string `json:"excluded_names,omitempty"`
}

func (c *Config) Normalize() {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	c.RecordName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.RecordName)), ".")
	c.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Domain)), ".")
	c.ZoneID = strings.TrimSpace(c.ZoneID)
	c.Token = strings.TrimSpace(c.Token)
	c.SecretID = strings.TrimSpace(c.SecretID)
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	c.Region = strings.TrimSpace(c.Region)
	c.Line = strings.TrimSpace(c.Line)
	c.WebhookURL = strings.TrimSpace(c.WebhookURL)
	c.Endpoint = strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	if c.Provider == "huaweicloud" && c.Region == "" {
		c.Region = "cn-north-4"
	}
	if c.Provider == "dnspod" && c.Line == "" {
		c.Line = "默认"
	}
	if c.TTL <= 0 {
		c.TTL = 60
	}
	if c.OfflineSeconds <= 0 {
		c.OfflineSeconds = 20
	}
}

func (c Config) Validate() error {
	if !c.Enabled && c.Provider == "" {
		return nil
	}
	switch c.Provider {
	case "cloudflare", "dnspod", "huaweicloud", "webhook":
	default:
		return errors.New("DNS 服务商无效，支持 cloudflare、dnspod、huaweicloud 或 webhook")
	}
	if !c.Enabled {
		return nil
	}
	if !c.IPv4 && !c.IPv6 {
		return errors.New("至少启用 IPv4 或 IPv6 解析记录")
	}
	if c.RecordName == "" || strings.ContainsAny(c.RecordName, " \t\r\n/") {
		return errors.New("解析域名无效")
	}
	if c.TTL < 1 || c.TTL > 86400 {
		return errors.New("TTL 须在 1–86400 秒之间")
	}
	if c.OfflineSeconds < 10 || c.OfflineSeconds > 3600 {
		return errors.New("离线摘除阈值须在 10–3600 秒之间")
	}
	switch c.Provider {
	case "cloudflare":
		if c.ZoneID == "" || c.Token == "" {
			return errors.New("Cloudflare 需要填写 Zone ID 和 API Token")
		}
	case "dnspod":
		if c.Domain == "" || c.SecretID == "" || c.SecretKey == "" {
			return errors.New("DNSPod 需要填写主域名、SecretId 和 SecretKey")
		}
	case "huaweicloud":
		if c.ZoneID == "" || c.SecretID == "" || c.SecretKey == "" {
			return errors.New("华为云 DNS 需要填写 Zone ID、AK 和 SK")
		}
	case "webhook":
		u, err := url.Parse(c.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("Webhook 地址无效")
		}
	}
	return nil
}

func (c Config) Masked() Config {
	out := c
	out.HasToken = c.Token != ""
	out.HasSecretKey = c.SecretKey != ""
	out.Token = ""
	out.SecretKey = ""
	return out
}
