package rout

import (
	"net"
	"net/url"
	"testing"
)

func TestTUICOutboundPreservesIPv6CredentialsAndExplicitUDPMode(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	const password = "test:@+#/密码"
	const addr = "2001:db8::7"
	for _, mode := range []string{"", "native", "quic"} {
		t.Run("mode="+mode, func(t *testing.T) {
			u := url.URL{Scheme: "tuic", Host: net.JoinHostPort(addr, "8443"), User: url.UserPassword(uuid, password)}
			q := url.Values{"alpn": {"h3"}, "sni": {"tuic.example.test"}}
			if mode != "" {
				q.Set("udp_relay_mode", mode)
			}
			u.RawQuery = q.Encode()
			out, err := URIOutbound(u.String())
			if err != nil {
				t.Fatal("valid TUIC URI did not convert")
			}
			if out["server"] != addr || out["server_port"] != 8443 || out["uuid"] != uuid || out["password"] != password {
				t.Fatal("TUIC endpoint or credentials changed in conversion")
			}
			got, set := out["udp_relay_mode"]
			if (mode == "" && set) || (mode != "" && got != mode) {
				t.Fatalf("UDP relay mode = %v, want %q (empty means engine default)", got, mode)
			}
			tls, ok := out["tls"].(M)
			if !ok || tls["server_name"] != "tuic.example.test" {
				t.Fatal("TLS SNI changed in conversion")
			}
		})
	}
}
