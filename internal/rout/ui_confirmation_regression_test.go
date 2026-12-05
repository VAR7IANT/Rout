package rout

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTelegramImportCopyConfirmation(t *testing.T) {
	a := testApp(t)
	p := fixture(t, protoMTP)
	for _, tc := range []struct {
		name, input string
		copy        bool
		err         error
	}{
		{"enter", "\n", true, nil},
		{"no", "n\n", false, nil},
		{"invalid then enter", "maybe\n\n", true, nil},
		{"eof", "", false, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, out := testUI(a, tc.input)
			if e := u.copyTelegramImportLink(p); !errors.Is(e, tc.err) {
				t.Fatal(e)
			}
			if !strings.Contains(out.String(), "Copy Telegram import link [Y/n]") {
				t.Fatalf("prompt did not show the default: %s", out)
			}
			if copied := strings.Contains(out.String(), "Copy the complete link above"); copied != tc.copy {
				t.Fatalf("copy branch = %v, want %v: %s", copied, tc.copy, out)
			}
		})
	}
}

func TestProtocolSelectionUsesMenuNavigationAndNormalizedNumbers(t *testing.T) {
	a := testApp(t)
	for _, tc := range []struct {
		name, input string
		want        []string
		err         error
		invalid     bool
	}{
		{"enter selects prompt default", "\n", []string{"vless"}, nil, false},
		{"full width", "１，９\n", []string{"vless", protoMTP}, nil, false},
		{"duplicates after normalization", "1 ０１\n9\n", []string{protoMTP}, nil, true},
		{"out of range", "42\n9\n", []string{protoMTP}, nil, true},
		{"back", "返回\n", nil, nil, false},
		{"cancel", "０\n", nil, nil, false},
		{"quit", "Ｑ\n", nil, errQuit, false},
		{"eof", "", nil, io.EOF, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, out := testUI(a, tc.input)
			if got := u.selectProtocols(); !reflect.DeepEqual(got, tc.want) || !errors.Is(u.err, tc.err) {
				t.Fatalf("got %v (%v); want %v (%v): %s", got, u.err, tc.want, tc.err, out)
			}
			if invalid := strings.Contains(out.String(), a.T("协议编号无效或重复")); invalid != tc.invalid {
				t.Fatalf("invalid warning = %v, want %v: %s", invalid, tc.invalid, out)
			}
		})
	}
}

func TestSubscriptionHTTPSRemovalEnterKeepsConfiguration(t *testing.T) {
	sc, f := newFakeSubscriptionHTTPS(t)
	a := sc.a
	a.Language = "en"
	if e := a.DeploySubscriptionHTTPS("sub.example.com", false); e != nil {
		t.Fatal(e)
	}
	u, out := testUI(a, "\n")
	if e := u.subscriptionHTTPSRemove(); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(out.String(), "Confirm removal of Rout-managed subscription HTTPS configuration [y/N]") {
		t.Fatalf("dangerous prompt did not show default No: %s", out)
	}
	if s, e := a.loadHTTPSState(); e != nil || s.Removed || !inspectCaddyDomain(f.activeJSON, "sub.example.com", 8787).Correct {
		t.Fatalf("Enter did not keep the existing HTTPS route: %+v, %v", s, e)
	}
	u, _ = testUI(a, "YES\n")
	if e := u.subscriptionHTTPSRemove(); e != nil {
		t.Fatal(e)
	}
	if s, e := a.loadHTTPSState(); e != nil || !s.Removed || inspectCaddyDomain(f.activeJSON, "sub.example.com", 8787).Found {
		t.Fatalf("explicit yes did not remove the HTTPS route: %+v, %v", s, e)
	}
}

func TestSubscriptionHTTPSAdoptionEnterDoesNotTransferOwnership(t *testing.T) {
	sc, f := newFakeSubscriptionHTTPS(t)
	a := sc.a
	a.Language = "en"
	const domain = "external.example.com"
	f.external(t, domain, true)
	u, out := testUI(a, "3\n\n0\n")
	if _, e := u.existingSubscriptionHTTPS(domain); e != nil {
		t.Fatal(e)
	}
	if s, _ := a.loadHTTPSState(); s.Ownership == "managed" || s.Ownership == "adopted" {
		t.Fatal("Enter granted Rout ownership of the external configuration")
	}
	if !strings.Contains(out.String(), "Confirm adoption of this isolated subscription configuration file [y/N]") {
		t.Fatalf("dangerous prompt did not show default No: %s", out)
	}
	u, _ = testUI(a, "3\ny\n")
	if _, e := u.existingSubscriptionHTTPS(domain); e != nil {
		t.Fatal(e)
	}
	if s, e := a.loadHTTPSState(); e != nil || s.Ownership != "adopted" {
		t.Fatalf("explicit yes did not transfer ownership: %s %v", s.Ownership, e)
	}
}

func TestPanelUninstallKeepsHTTPSUnlessSeparatelyConfirmed(t *testing.T) {
	f := newPanelFake(t)
	a := f.sc.a
	a.Language = "en"
	if _, e := a.DeployWebHTTPS("panel.example.com", WebHTTPSOptions{}); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		input       string
		uninstalled bool
	}{
		{"\n", false},
		{"UNINSTALL\n\n", true},
	} {
		u, out := testUI(a, tc.input)
		var called bool
		u.webService = func(action string) error {
			if action != "uninstall" {
				t.Fatalf("unexpected service action %q", action)
			}
			called = true
			return nil
		}
		if e := u.webUninstall(); (e == nil) != tc.uninstalled || called != tc.uninstalled {
			t.Fatalf("uninstall called=%v, err=%v: %s", called, e, out)
		}
		if _, e := os.Stat(a.webHTTPSFile()); e != nil {
			t.Fatalf("HTTPS removed by Enter: %v", e)
		}
		if tc.uninstalled && !strings.Contains(out.String(), "certificates and other sites are kept) [y/N]") {
			t.Fatalf("optional removal did not default to No: %s", out)
		}
	}
}

func TestInteractiveExportAndBackupPreserveExistingFileOnEnter(t *testing.T) {
	a := testApp(t)
	p := fixture(t, "vless")
	s := State{Schema: 1, Profiles: []Profile{p}}
	for _, tc := range []struct {
		name, prefix string
		run          func(*UI) error
	}{
		{"client config", "", func(u *UI) error { return u.exportClient(p) }},
		{"all links", "y\n", func(u *UI) error { return u.exportAll(s) }},
		{"backup", "1\n", (*UI).backupMenu},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "existing")
			if e := os.WriteFile(path, []byte("original"), 0600); e != nil {
				t.Fatal(e)
			}
			u, out := testUI(a, tc.prefix+path+"\n\n")
			if e := tc.run(u); e != nil {
				t.Fatal(e)
			}
			if got, e := os.ReadFile(path); e != nil || string(got) != "original" ||
				!strings.Contains(out.String(), "The file already exists; overwrite it [y/N]") {
				t.Fatalf("Enter changed the existing file or did not show the deny default: %v; %s", e, out)
			}
			u, _ = testUI(a, tc.prefix+path+"\nYES\n")
			if e := tc.run(u); e != nil {
				t.Fatal(e)
			}
			if got, e := os.ReadFile(path); e != nil || len(got) == 0 || string(got) == "original" {
				t.Fatalf("explicit approval did not save the file: %v", e)
			}
		})
	}
}
