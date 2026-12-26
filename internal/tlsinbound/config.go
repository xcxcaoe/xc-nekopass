package tlsinbound

import (
	"crypto/x509"
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const MaxQUICHopPorts = 200

type Config struct {
	Name                    string   `json:"name"`
	Port                    int      `json:"port"`
	QUICHopPorts            string   `json:"quic_hop_ports,omitempty"`
	QUICObfsMode            string   `json:"quic_obfs_mode,omitempty"`
	QUICObfsKey             string   `json:"quic_obfs_key,omitempty"`
	ProbeBanThreshold       int      `json:"probe_ban_threshold,omitempty"`
	ProbeBanSeconds         int      `json:"probe_ban_seconds,omitempty"`
	Enabled                 bool     `json:"enabled"`
	ProxyAccept             string   `json:"proxy_accept"`
	AllowedSNI              []string `json:"allowed_sni"`
	RejectEmptySNI          bool     `json:"reject_empty_sni"`
	UnknownSNIAction        string   `json:"unknown_sni_action"`
	DefaultRuleID           int64    `json:"default_rule_id"`
	MaxHandshakes           int      `json:"max_handshakes"`
	HandshakeTimeoutSeconds int      `json:"handshake_timeout_seconds"`
}
type OriginTLS struct {
	Enabled    bool     `json:"enabled"`
	ServerName string   `json:"server_name"`
	RootCA     string   `json:"root_ca"`
	ALPN       []string `json:"alpn"`
}

func DefaultConfig() Config {
	return Config{Enabled: true, Port: 443, ProxyAccept: "off", AllowedSNI: []string{}, RejectEmptySNI: true, UnknownSNIAction: "reject", MaxHandshakes: 128, HandshakeTimeoutSeconds: 5}
}
func Name(raw string) (string, error) {
	raw = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	value, err := idna.Lookup.ToASCII(raw)
	if err != nil || value == "" || len(value) > 253 || strings.ContainsAny(value, "*/:\\@\x00\r\n") {
		return "", errors.New("SNI 须为有效域名，不含协议、端口或通配符")
	}
	if _, err = netip.ParseAddr(value); err == nil {
		return "", errors.New("SNI 必须是域名，不能填写 IP")
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("SNI 域名格式无效")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("SNI 域名格式无效")
			}
		}
	}
	return value, nil
}
func Names(values []string) ([]string, error) {
	if len(values) < 1 || len(values) > 32 {
		return nil, errors.New("请填写 1–32 个 SNI 域名")
	}
	out := []string{}
	for _, v := range values {
		name, err := Name(v)
		if err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
func ALPN(values []string) error {
	if len(values) > 8 {
		return errors.New("ALPN 最多 8 个协议")
	}
	for _, v := range values {
		if len(v) == 0 || len(v) > 255 || strings.ContainsAny(v, "\r\n\x00") {
			return errors.New("ALPN 协议格式无效")
		}
	}
	return nil
}
func (c *Config) Allows(sni string) bool {
	if len(c.AllowedSNI) == 0 {
		return true
	}
	for _, suffix := range c.AllowedSNI {
		if strings.HasPrefix(suffix, ".") {
			if strings.HasSuffix(sni, suffix) && sni != suffix[1:] {
				return true
			}
		} else if sni == suffix || strings.HasSuffix(sni, "."+suffix) {
			return true
		}
	}
	return false
}
func (c *Config) Normalize() error {
	d := DefaultConfig()
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len([]rune(c.Name)) > 64 {
		return errors.New("共享入口名称须为 1–64 字")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("TLS 监听端口须为 1–65535")
	}
	if c.ProxyAccept == "" {
		c.ProxyAccept = "off"
	}
	if c.ProxyAccept != "off" && c.ProxyAccept != "auto" {
		return errors.New("共享入口 PROXY 接收仅支持开启或关闭")
	}
	if c.UnknownSNIAction == "" {
		c.UnknownSNIAction = "reject"
	}
	if c.UnknownSNIAction != "reject" && c.UnknownSNIAction != "default_rule" {
		return errors.New("未知 SNI 处理方式无效")
	}
	if c.UnknownSNIAction == "default_rule" && c.DefaultRuleID < 1 {
		return errors.New("请选择管理员默认规则")
	}
	if c.UnknownSNIAction == "reject" {
		c.DefaultRuleID = 0
	}
	if c.MaxHandshakes == 0 {
		c.MaxHandshakes = d.MaxHandshakes
	}
	if c.HandshakeTimeoutSeconds == 0 {
		c.HandshakeTimeoutSeconds = d.HandshakeTimeoutSeconds
	}
	if c.MaxHandshakes < 1 || c.MaxHandshakes > 4096 || c.HandshakeTimeoutSeconds < 1 || c.HandshakeTimeoutSeconds > 30 {
		return errors.New("ClientHello 并发读取须为 1–4096，读取超时须为 1–30 秒")
	}
	if len(c.AllowedSNI) > 128 {
		return errors.New("SNI 允许范围最多 128 条")
	}
	out := []string{}
	for _, v := range c.AllowedSNI {
		v = strings.TrimSpace(v)
		dot := strings.HasPrefix(v, ".")
		n, err := Name(strings.TrimPrefix(v, "."))
		if err != nil {
			return err
		}
		if dot {
			n = "." + n
		}
		out = append(out, n)
	}
	slices.Sort(out)
	c.AllowedSNI = slices.Compact(out)

	_, normalizedHop, err := ParseQUICHopPorts(c.QUICHopPorts, c.Port)
	if err != nil {
		return err
	}
	c.QUICHopPorts = normalizedHop

	if err := NormalizeQUICObfs(&c.QUICObfsMode, &c.QUICObfsKey); err != nil {
		return err
	}
	if err := NormalizeProbeBan(&c.ProbeBanThreshold, &c.ProbeBanSeconds); err != nil {
		return err
	}

	return nil
}

func NormalizeQUICObfs(mode, key *string) error {
	m := strings.ToLower(strings.TrimSpace(*mode))
	if m == "" {
		m = "off"
	}
	if m != "off" && m != "compat" && m != "required" {
		return errors.New("QUIC 传输混淆模式无效，仅支持关闭（off）、兼容双模（compat）或强制混淆（required）")
	}
	k := strings.TrimSpace(*key)
	if strings.ContainsAny(k, "\r\n\x00") {
		return errors.New("QUIC 混淆密钥不能包含换行或控制字符")
	}
	if len(k) > 128 {
		return errors.New("QUIC 混淆密钥长度不能超过 128 字符")
	}
	if m != "off" && len(k) < 4 {
		return errors.New("启用 QUIC Salamander 传输混淆时，混淆密钥长度须为 4–128 字符")
	}
	*mode = m
	*key = k
	return nil
}

func NormalizeProbeBan(threshold, seconds *int) error {
	if *threshold < 0 || *threshold > 100 {
		return errors.New("主动探测封禁阈值须为 0（关闭）或 3–100 次/分钟")
	}
	if *threshold > 0 && *threshold < 3 {
		return errors.New("主动探测封禁阈值启用时须至少为 3 次/分钟，避免误伤正常重连")
	}
	if *seconds == 0 {
		*seconds = 600
	}
	if *seconds < 60 || *seconds > 86400 {
		return errors.New("探测来源静默封禁时长须为 60–86400 秒")
	}
	return nil
}

// ParseQUICHopPorts parses a comma- or whitespace-separated list of ports/ranges
// (e.g. "20531-20580" or "20530-20580,20600-20620") into sorted unique extra UDP
// hopping ports excluding primaryPort, along with a canonical range string.
func ParseQUICHopPorts(spec string, primaryPort int) ([]int, string, error) {
	spec = strings.TrimSpace(strings.ReplaceAll(spec, "，", ","))
	if spec == "" {
		return nil, "", nil
	}
	if len(spec) > 512 {
		return nil, "", errors.New("QUIC 跳跃端口范围过长")
	}
	tokens := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	seen := make(map[int]bool)
	extra := make([]int, 0)
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			parts := strings.Split(tok, "-")
			if len(parts) != 2 {
				return nil, "", fmt.Errorf("QUIC 跳跃端口范围 %q 格式无效，示例：20531-20580", tok)
			}
			start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, "", fmt.Errorf("QUIC 跳跃端口范围 %q 无效，端口须在 1–65535 且起始不大于结束", tok)
			}
			if end-start+1 > MaxQUICHopPorts+1 {
				return nil, "", fmt.Errorf("QUIC 跳跃端口数量不能超过 %d 个（推荐 30–100 个，兼顾抗国内 UDP 丢包与隐蔽防扫描）", MaxQUICHopPorts)
			}
			for p := start; p <= end; p++ {
				if p == primaryPort || seen[p] {
					continue
				}
				seen[p] = true
				extra = append(extra, p)
				if len(extra) > MaxQUICHopPorts {
					return nil, "", fmt.Errorf("QUIC 跳跃端口数量不能超过 %d 个（推荐 30–100 个，兼顾抗国内 UDP 丢包与隐蔽防扫描）", MaxQUICHopPorts)
				}
			}
		} else {
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > 65535 {
				return nil, "", fmt.Errorf("QUIC 跳跃端口 %q 无效，须为 1–65535", tok)
			}
			if p == primaryPort || seen[p] {
				continue
			}
			seen[p] = true
			extra = append(extra, p)
			if len(extra) > MaxQUICHopPorts {
				return nil, "", fmt.Errorf("QUIC 跳跃端口数量不能超过 %d 个（推荐 30–100 个，兼顾抗国内 UDP 丢包与隐蔽防扫描）", MaxQUICHopPorts)
			}
		}
	}
	if len(extra) == 0 {
		return nil, "", nil
	}
	slices.Sort(extra)
	var ranges []string
	rStart, rEnd := extra[0], extra[0]
	for _, p := range extra[1:] {
		if p == rEnd+1 {
			rEnd = p
			continue
		}
		if rStart == rEnd {
			ranges = append(ranges, strconv.Itoa(rStart))
		} else {
			ranges = append(ranges, fmt.Sprintf("%d-%d", rStart, rEnd))
		}
		rStart, rEnd = p, p
	}
	if rStart == rEnd {
		ranges = append(ranges, strconv.Itoa(rStart))
	} else {
		ranges = append(ranges, fmt.Sprintf("%d-%d", rStart, rEnd))
	}
	return extra, strings.Join(ranges, ","), nil
}

// ParseTargetPortRange parses "host:port", "[IPv6]:port", or UDP port ranges
// like "host:20001-23001" / "[IPv6]:20001-23001".
func ParseTargetPortRange(raw string) (host string, startPort, endPort int, isRange bool, err error) {
	h, p, e := net.SplitHostPort(strings.TrimSpace(raw))
	if e != nil || h == "" || p == "" {
		return "", 0, 0, false, errors.New("invalid target")
	}
	if strings.Contains(p, "-") {
		parts := strings.Split(p, "-")
		if len(parts) != 2 {
			return "", 0, 0, false, errors.New("invalid target port range")
		}
		s, e1 := strconv.Atoi(parts[0])
		en, e2 := strconv.Atoi(parts[1])
		if e1 != nil || e2 != nil || s < 1 || en > 65535 || s > en {
			return "", 0, 0, false, errors.New("invalid target port range")
		}
		return h, s, en, s != en, nil
	}
	n, pe := strconv.Atoi(p)
	if pe != nil || n < 1 || n > 65535 {
		return "", 0, 0, false, errors.New("invalid target port")
	}
	return h, n, n, false, nil
}
func (o *OriginTLS) Normalize() error {
	if o.ServerName != "" {
		value, err := Name(o.ServerName)
		if err != nil {
			return err
		}
		o.ServerName = value
	}
	if len(o.RootCA) > 131072 {
		return errors.New("回源 CA 证书过长")
	}
	if o.RootCA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(o.RootCA)) {
			return errors.New("回源 CA 证书无效")
		}
	}
	return ALPN(o.ALPN)
}
