package rout

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServiceLogTailDiscardsIncompleteLines(t *testing.T) {
	var tail boundedLogTail
	_, _ = tail.Write([]byte(strings.Repeat("x", serviceLogLimit+100)))
	_, _ = tail.Write([]byte("credential-fragment\nnetwork startup failure\n"))
	if got := tailText(tail.bytes(), 10); got != "network startup failure" {
		t.Fatalf("log tail preserved a cut line or lost the complete line (length %d)", len(got))
	}
	if cap(tail.buf) != serviceLogLimit {
		t.Fatalf("tail capacity: %d", cap(tail.buf))
	}
}

func TestServiceLogRedactsAllKnownNodeCredentials(t *testing.T) {
	st := State{Profiles: []Profile{
		{Protocol: "hy2", Password: "short-hy2-value"},
		{Protocol: "vless", PrivateKey: "short-reality-key", ShortID: "ffeeddccbbaa0011"},
		{Protocol: "tuic", UUID: "9fd7c6b6-89d8-477d-94c7-b20d07bc1981", Password: "short-tuic-value"},
	}}
	secrets := []string{"short-hy2-value", "short-reality-key", "ffeeddccbbaa0011", "9fd7c6b6-89d8-477d-94c7-b20d07bc1981", "short-tuic-value", "https://example.org/s/" + strings.Repeat("a", 43)}
	got := redactServiceLog([]byte("TLS connect failed\n"+strings.Join(secrets, " ")), 2, st)
	for i, secret := range secrets {
		if strings.Contains(got, secret) {
			t.Fatalf("log includes secret %d", i)
		}
	}
	if !strings.Contains(got, "TLS connect failed") {
		t.Fatal("diagnostic context missing")
	}
}

func TestOpenRCLogRotationBoundsArchive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rout.log")
	if e := os.WriteFile(path, []byte("0123456789abcdef"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := rotateLog(path, 4); e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(path + ".1")
	if e != nil || string(got) != "89abcdef" {
		t.Fatalf("unexpected archive: %q, %v", got, e)
	}
	st, e := os.Stat(path)
	if e != nil || st.Size() != 0 {
		t.Fatalf("unexpected active log size: %v %v", st, e)
	}
}
