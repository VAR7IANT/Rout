package rout

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveTrafficPreservesOwnedCountersWhenJournalIsMissing(t *testing.T) {
	a, m, p := trafficTestApp(t)
	s := m.values[p.ID]
	s.Up, s.Down = 123, 456
	m.values[p.ID] = s
	if err := os.Remove(filepath.Join(a.Home, "traffic.json")); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := a.removeTraffic(p); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if _, err := m.Read(p); !errors.Is(err, errMeterMissing) {
			t.Fatalf("attempt %d: owned meter remains: %v", i, err)
		}
		db, err := a.loadTraffic()
		if err != nil {
			t.Fatal(err)
		}
		r, ok := db.Records[p.ID]
		if !ok || !r.Incomplete || r.RawUp != 123 || r.RawDown != 456 {
			t.Fatalf("attempt %d: archive did not retain known usage: %+v", i, r)
		}
	}
}

type vanishingTrafficMeter struct{ *fakeMeter }

func (m vanishingTrafficMeter) Delete(p Profile) error {
	_ = m.fakeMeter.Delete(p)
	return errMeterMissing
}

func TestRemoveTrafficAcceptsConcurrentDisappearance(t *testing.T) {
	a, m, p := trafficTestApp(t)
	a.trafficMeter = vanishingTrafficMeter{m}
	if err := a.removeTraffic(p); err != nil {
		t.Fatal(err)
	}
	if err := a.removeTraffic(p); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveTrafficMissingJournalDoesNotIgnoreMeterReadError(t *testing.T) {
	a, m, p := trafficTestApp(t)
	db, err := a.loadTraffic()
	if err != nil {
		t.Fatal(err)
	}
	delete(db.Records, p.ID)
	if err := a.saveTraffic(db); err != nil {
		t.Fatal(err)
	}
	m.fail = true
	if err := a.removeTraffic(p); err == nil {
		t.Fatal("ignored meter verification failure")
	}
	if _, exists := m.values[p.ID]; !exists {
		t.Fatal("removed a meter that could not be verified")
	}
}

func TestRemoveTrafficWaitsForMeterJournalLock(t *testing.T) {
	a, _, p := trafficTestApp(t)
	unlock, err := a.trafficLock()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.removeTraffic(p) }()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("traffic cleanup bypassed the held lock: %v", err)
	case <-time.After(125 * time.Millisecond):
		unlock()
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("traffic cleanup did not resume")
	}
}

// Run only through the existing disposable-network-namespace kernel suite.
func TestKernelRemoveTrafficWithoutJournalKeepsOtherMeters(t *testing.T) {
	a := kernelApp(t)
	deleted := kernelProfile(t, a, "127.0.0.1", "udp")
	retained := kernelProfile(t, a, "127.0.0.1", "udp")
	c, got := udpEcho(t, deleted, true)
	sendUDP(t, c, got, 100, true)
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 100)); err != nil || n != 100 {
		t.Fatalf("UDP echo: wrote 100, read %d: %v", n, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := a.meter().Read(deleted)
	if err != nil || before.Up != 128 || before.Down != 128 {
		t.Fatalf("unexpected IPv4 UDP counters: %+v: %v", before, err)
	}
	if err := os.Remove(filepath.Join(a.Home, "traffic.json")); err != nil {
		t.Fatal(err)
	}
	if err := a.removeTraffic(deleted); err != nil {
		t.Fatal(err)
	}
	if _, err := a.meter().Read(deleted); !errors.Is(err, errMeterMissing) {
		t.Fatalf("deleted meter remains: %v", err)
	}
	if _, err := a.meter().Read(retained); err != nil {
		t.Fatalf("unrelated meter changed: %v", err)
	}
	db, err := a.loadTraffic()
	if err != nil {
		t.Fatal(err)
	}
	r := db.Records[deleted.ID]
	if !r.Incomplete || r.RawUp != before.Up || r.RawDown != before.Down {
		t.Fatalf("archive did not retain known counters: %+v", r)
	}
}

func TestNFTDeleteDistinguishesDisappearanceFromWriteFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	marker := filepath.Join(dir, "present")
	t.Setenv("ROUT_FAKE_NFT_PRESENT", marker)
	const script = `#!/bin/sh
case "$1" in
-j)
	if [ ! -f "$ROUT_FAKE_NFT_PRESENT" ]; then
		echo 'list table: No such file or directory' >&2
		exit 1
	fi
	printf '{"nftables":[{"table":{"family":"inet","name":"%s","comment":"Rout traffic v1"}}]}\n' "$5"
	;;
-f)
	if [ "$ROUT_FAKE_NFT_REMOVE" = yes ]; then
		rm "$ROUT_FAKE_NFT_PRESENT"
	fi
	echo 'delete table: Operation not permitted' >&2
	exit 1
	;;
*) exit 100 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	m := nftMeter{home: dir}
	p := Profile{ID: "0123456789ab"}
	for _, disappear := range []string{"no", "yes"} {
		t.Run(disappear, func(t *testing.T) {
			t.Setenv("ROUT_FAKE_NFT_REMOVE", disappear)
			if err := os.WriteFile(marker, nil, 0600); err != nil {
				t.Fatal(err)
			}
			err := m.Delete(p)
			if err == nil || errors.Is(err, errMeterMissing) != (disappear == "yes") {
				t.Fatalf("unexpected delete result: %v", err)
			}
		})
	}
}

func TestRemoveTrafficRejectsInvalidArchivedTrafficPolicy(t *testing.T) {
	a, m, p := trafficTestApp(t)
	if err := os.Remove(filepath.Join(a.Home, "traffic.json")); err != nil {
		t.Fatal(err)
	}
	p.Traffic = &TrafficPolicy{BillingDay: 1, Timezone: "not/a/zone"}
	if err := a.removeTraffic(p); err == nil {
		t.Fatal("malformed archived policy accepted")
	}
	if _, err := m.Read(p); err != nil {
		t.Fatalf("meter removed despite malformed archive policy: %v", err)
	}
}
