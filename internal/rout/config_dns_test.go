package rout

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingBoxDNSForNamedDestinationsAndUpstreams(t *testing.T) {
	for _, policy := range []string{"", outIPv4First, outIPv6First, outIPv4Only, outIPv6Only} {
		t.Run(policy, func(t *testing.T) {
			p := fixture(t, "socks5")
			p.OutboundPolicy = policy
			p.Outbound = &Proxy{Protocol: "socks5", Host: "localhost", Port: 1080}
			cfg := egressNodeConfig(t, p)
			route := cfg["route"].(M)
			dns := cfg["dns"].(M)
			servers := dns["servers"].([]any)
			if route["default_domain_resolver"] != egressDNSTag || len(servers) != 1 ||
				servers[0].(M)["tag"] != egressDNSTag || servers[0].(M)["type"] != "local" ||
				servers[0].(M)["prefer_go"] != true {
				t.Fatalf("server has no working host resolver: route=%v dns=%v", route, dns)
			}
			if s := nodePolicyStrategy(policy); s != "" {
				if r := egressOutbound(t, cfg)["domain_resolver"].(M); r["strategy"] != s || r["server"] != egressDNSTag {
					t.Fatalf("explicit dial policy not applied: %v", r)
				}
			} else if _, found := egressOutbound(t, cfg)["domain_resolver"]; found {
				t.Fatal("Auto must inherit the host resolver without an override")
			}
			client, err := ClientConfig(p, "localhost", 1080, 2080)
			if err != nil {
				t.Fatal(err)
			}
			if client["route"].(M)["default_domain_resolver"] != egressDNSTag || client["dns"].(M)["servers"].([]any)[0].(M)["type"] != "local" {
				t.Fatal("named endpoint in portable export has no host resolver")
			}
		})
	}
}

func TestIntegrationSingBoxSystemDNSSOCKS5AndSOCKS5H(t *testing.T) {
	if os.Getenv("ROUT_SKIP_SINGBOX_RUNTIME") == "1" {
		t.Skip("runtime explicitly disabled")
	}
	dir := os.Getenv("ROUT_TEST_ENGINES")
	if dir == "" {
		t.Skip("set ROUT_TEST_ENGINES to the verified sing-box directory")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl required to exercise SOCKS5 and SOCKS5H")
	}
	a := &App{Home: t.TempDir(), BinDir: dir, ServiceMode: "none"}
	p := fixture(t, "socks5")
	p.Listen, p.PublicHost = "127.0.0.1", "127.0.0.1"
	port, err := freeNodePort(p)
	if err != nil {
		t.Fatal(err)
	}
	p.Port, p.PublicPort = port, port
	if err := a.writeProfile(p); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(a.profileDir(p.ID), "config.json")
	if err := a.checkConfig(config); err != nil {
		t.Fatal(err)
	}
	startEngine(t, profileSockets(p), a.enginePath("sing-box"), "run", "-c", config)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "local origin")
	}))
	defer origin.Close()
	host, originPort, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// httptest listens only on IPv4 here. Some runners resolve localhost to
	// ::1 first and SOCKS5 curl sends just that one address. Pin only curl's
	// local lookup to the fixture IP; SOCKS5H must still send the unmodified
	// hostname for sing-box to resolve via the generated configuration.
	target := strings.Replace(origin.URL, host, "localhost", 1)
	for _, mode := range []string{"socks5", "socks5h"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"-fsS", "--max-time", "5", "--noproxy", "",
				"--proxy", mode + "://" + p.Listen + ":" + itoa(p.Port), "--proxy-user",
				p.Username + ":" + p.Password}
			if mode == "socks5" {
				args = append(args, "--resolve", "localhost:"+originPort+":"+host)
			}
			result, err := exec.Command(curl, append(args, target)...).CombinedOutput()
			if err != nil || string(result) != "local origin" {
				t.Fatalf("request through generated %s config failed: %v %s", mode, err, result)
			}
		})
	}
}
