package rout

import (
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
)

type M = map[string]any

// proxyConfig builds the sing-box outbound (tag "egress") for an outbound proxy. It never
// falls back to a direct connection: if a stored remote-node link cannot be converted
// (which validation prevents), the outbound points at a closed local port so traffic
// fails instead of leaving from this server's own address.
func proxyConfig(p Proxy) M {
	if p.Protocol == proxyNode {
		out, e := URIOutbound(p.Link)
		if e != nil {
			return M{"type": "socks", "tag": "egress", "server": "127.0.0.1", "server_port": 1, "version": "5", "network": "tcp"}
		}
		out["tag"] = "egress"
		return out
	}
	t := p.Protocol
	if t == "socks5" {
		t = "socks"
	}
	if t == "https" {
		t = "http"
	}
	out := M{"type": t, "tag": "egress", "server": p.Host, "server_port": p.Port, "username": p.Username, "password": p.Password}
	if p.Protocol == "https" {
		// Explicit opt-in only. System trust roots and the configured host (or IP SAN)
		// are verified. Never retry with TLS disabled after a handshake failure.
		name := p.Host
		if p.TLSName != "" {
			name = p.TLSName
		}
		out["tls"] = M{"enabled": true, "server_name": name, "min_version": "1.2"}
	}
	if t == "socks" {
		out["version"] = "5"
		out["network"] = "tcp"
	}
	return out
}

// HTTP and unverified third-party SOCKS UDP are TCP-only. No direct fallback exists.
func serverConfig(p Profile, dir string) (M, error) {
	if p.mtpNode() {
		return nil, errors.New("MTP 节点使用 mtg 配置文件")
	}
	if p.snellOfficial() {
		// snell-server reads its own INI file (snell.go), never a sing-box JSON document.
		return nil, errors.New("Snell 节点使用 snell-server 配置文件")
	}
	if p.Kind == "relay" {
		if p.nativeRelay() {
			cfg, e := nativeRelayConfigOf(p)
			if e != nil {
				return nil, e
			}
			b, e := json.Marshal(cfg)
			if e != nil {
				return nil, e
			}
			var out M
			return out, json.Unmarshal(b, &out)
		}
		services := []any{}
		for _, n := range p.Networks() {
			s := M{"name": p.ID + "-" + n, "addr": net.JoinHostPort(p.Listen, itoa(p.Port)), "handler": M{"type": n}, "listener": M{"type": n}, "forwarder": M{"nodes": []any{M{"name": "target", "addr": p.Target}}}}
			if n == "udp" {
				s["listener"] = M{"type": "udp", "metadata": M{"keepAlive": true, "ttl": "60s"}}
			}
			services = append(services, s)
		}
		return M{"services": services, "log": M{"level": "warn", "format": "json"}}, nil
	}
	in := M{"tag": "entry", "listen": p.Listen, "listen_port": p.Port}
	switch p.Protocol {
	case "socks5", "http":
		if _, e := p.classicProxyAt(p.PublicHost, p.PublicPort); e != nil {
			return nil, e
		}
		in["type"] = p.Protocol
		if p.Protocol == "socks5" {
			in["type"] = "socks"
		}
		in["users"] = []any{M{"username": p.Username, "password": p.Password}}
	case "vless", "anytls":
		in["type"] = p.Protocol
		in["tls"] = M{"enabled": true, "server_name": p.SNI, "reality": M{"enabled": true, "handshake": M{"server": p.SNI, "server_port": 443}, "private_key": p.PrivateKey, "short_id": []string{p.ShortID}}}
		if p.Protocol == "vless" {
			in["users"] = []any{M{"uuid": p.UUID, "flow": "xtls-rprx-vision"}}
		} else {
			in["users"] = []any{M{"name": p.ID, "password": p.Password}}
		}
	case protoAnyTLSTLS:
		in["type"] = "anytls"
		in["users"] = []any{M{"name": p.ID, "password": p.Password}}
		in["tls"] = M{"enabled": true, "server_name": p.SNI, "certificate_path": filepath.Join(dir, "tls.crt"), "key_path": filepath.Join(dir, "tls.key")}
	case protoSnell:
		// sing-box's Snell server (1.14+): only the documented keys; mode / obfs keep their
		// defaults, which are what the official server and Surge use.
		in["type"] = "snell"
		in["version"] = 5
		if p.snellVersion() == snellV6 {
			in["version"] = 6
		}
		in["psk"] = p.Password
	case "ss":
		in["type"] = "shadowsocks"
		in["method"] = p.Method
		in["password"] = p.Password
		if p.Network != "" {
			in["network"] = p.Network
		}
	case "hy2", "tuic":
		in["tls"] = M{"enabled": true, "server_name": p.SNI, "certificate_path": filepath.Join(dir, "tls.crt"), "key_path": filepath.Join(dir, "tls.key")}
		if p.Protocol == "hy2" {
			in["type"] = "hysteria2"
			in["users"] = []any{M{"password": p.Password}}
		} else {
			in["type"] = "tuic"
			in["users"] = []any{M{"uuid": p.UUID, "password": p.Password}}
			in["congestion_control"] = "bbr"
			in["tls"].(M)["alpn"] = []string{"h3"}
		}
	}
	out := M{"type": "direct", "tag": "egress"}
	rules := []any{}
	if p.Outbound != nil {
		out = proxyConfig(*p.Outbound)
		if p.Protocol != "socks5" {
			rules = append(rules, M{"network": "udp", "action": "reject"})
		}
	}
	// The node's outbound IP family (node_egress.go): dial options on the egress outbound, the
	// resolver they refer to, and for an "only" policy the rule that also covers destinations
	// that are IP addresses. Auto leaves the dial strategy unset.
	for k, v := range p.egressDial() {
		out[k] = v
	}
	if r := p.egressFamilyRule(); r != nil {
		rules = append(rules, r)
	}
	rules = append(rules, M{"inbound": []string{"entry"}, "action": "route", "outbound": "egress"})
	outbounds := []any{out}
	if p.AIRoute != nil {
		// AI rules come first so they win over the node's ordinary routing; they are scoped to
		// this node's own inbound. The AI exit is a separate outbound next to "egress".
		aiRules, aiOut := aiRouteRules(*p.AIRoute)
		rules = append(aiRules, rules...)
		if aiOut != nil {
			outbounds = append(outbounds, aiOut)
		}
	}
	if p.Protocol == "socks5" {
		rules = append([]any{M{"network": "udp", "action": "reject"}}, rules...)
	}
	if p.InboundMode == inIPv6 && p.Listen == "::" {
		// sing-box listens on "::" as a dual-stack socket and offers no IPV6_V6ONLY option.
		// An explicitly IPv6-only node therefore refuses IPv4 clients by source address,
		// ahead of every other rule.
		rules = append([]any{M{"inbound": []string{"entry"}, "source_ip_cidr": []string{"0.0.0.0/0"}, "action": "reject"}}, rules...)
	}
	logLevel := "warn"
	if p.classicProxyNode() {
		// sing-box logs submitted credentials at error level on failed proxy authentication.
		logLevel = "fatal"
	}
	cfg := M{"log": M{"level": logLevel, "timestamp": true}, "inbounds": []any{in}, "outbounds": outbounds, "route": M{"rules": rules, "final": "egress"}}
	withSingBoxSystemDNS(cfg, true)
	return cfg, nil
}

// ClientConfig exports a complete, portable sing-box configuration without server secrets.
func ClientConfig(p Profile, host string, port, localPort int) (M, error) {
	if p.mtpNode() {
		return nil, errMTPClient
	}
	if p.snellNode() {
		return nil, errNoClientConfig
	}
	var out M
	if p.Kind == "relay" {
		u, e := RewriteURI(p.TargetURI, host, port, p.Name)
		if e != nil {
			return nil, e
		}
		out, e = URIOutbound(u)
		if e != nil {
			return nil, e
		}
		return withSingBoxSystemDNS(M{"log": M{"level": "warn"}, "inbounds": []any{M{"type": "mixed", "listen": "127.0.0.1", "listen_port": localPort}}, "outbounds": []any{out}, "route": M{"final": "node"}}, false), nil
	}
	out = M{"tag": "node", "server": host, "server_port": port}
	switch p.Protocol {
	case "socks5", "http":
		proxy, e := p.classicProxyAt(host, port)
		if e != nil {
			return nil, e
		}
		out = proxyConfig(proxy)
		out["tag"] = "node"
	case "vless", "anytls":
		out["type"] = p.Protocol
		out["tls"] = M{"enabled": true, "server_name": p.SNI, "utls": M{"enabled": true, "fingerprint": "chrome"}, "reality": M{"enabled": true, "public_key": p.PublicKey, "short_id": p.ShortID}}
		if p.Protocol == "vless" {
			out["uuid"] = p.UUID
			out["flow"] = "xtls-rprx-vision"
		} else {
			out["password"] = p.Password
		}
	case protoAnyTLSTLS:
		out["type"] = "anytls"
		out["password"] = p.Password
		out["tls"] = M{"enabled": true, "server_name": p.SNI, "certificate": []string{p.CertPEM}}
	case "ss":
		out["type"] = "shadowsocks"
		out["method"] = p.Method
		out["password"] = p.Password
	case "hy2", "tuic":
		out["password"] = p.Password
		out["tls"] = M{"enabled": true, "server_name": p.SNI, "certificate": []string{p.CertPEM}}
		if p.Protocol == "hy2" {
			out["type"] = "hysteria2"
		} else {
			out["type"] = "tuic"
			out["uuid"] = p.UUID
			out["congestion_control"] = "bbr"
			out["tls"].(M)["alpn"] = []string{"h3"}
		}
	}
	return withSingBoxSystemDNS(M{"log": M{"level": "warn"}, "inbounds": []any{M{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": localPort}}, "outbounds": []any{out}, "route": M{"final": "node"}}, false), nil
}

// withSingBoxSystemDNS adds the current typed DNS schema. A route-level default
// serves the direct outbound's destination names, plus named upstreams (including
// AI exits and Reality handshakes). Explicit egress strategies still override it.
// Linux services use the resolver file (including a systemd-resolved stub or
// resolvconf-generated file) rather than depending on a working system D-Bus.
// The engine retries configured nameservers; Rout does not select a public DNS.
func withSingBoxSystemDNS(cfg M, linuxService bool) M {
	server := M{"type": "local", "tag": egressDNSTag}
	if linuxService {
		server["prefer_go"] = true
	}
	cfg["dns"] = M{"servers": []any{server}}
	cfg["route"].(M)["default_domain_resolver"] = egressDNSTag
	return cfg
}

func JSON(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
