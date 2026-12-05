package rout

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type pendingDeleteMeter struct {
	*fakeMeter
	failDelete bool
	deletes    int
}

func (m *pendingDeleteMeter) Delete(p Profile) error {
	m.deletes++
	if m.failDelete {
		return errors.New("injected meter cleanup failure")
	}
	return m.fakeMeter.Delete(p)
}

func TestProfileDeletionReportsCommittedCleanupAndRetries(t *testing.T) {
	a, fake, p := trafficTestApp(t)
	meter := &pendingDeleteMeter{fakeMeter: fake, failDelete: true}
	a.trafficMeter = meter
	web := newWebEnvFor(t, a)
	client := web.login()
	client.reauth()
	_ = client.get("/api/nodes") // fill the views cache before deletion
	path := "/api/nodes/" + p.ID
	reply := client.do("DELETE", path, nil)
	var result profileDeletion
	if err := json.Unmarshal(reply.Body.Bytes(), &result); err != nil || reply.Code != 200 || result.Count != 1 || len(result.CleanupPending) != 1 || result.CleanupPending[0] != p.ID {
		t.Fatalf("post-commit cleanup was reported as delete failure: %d %s", reply.Code, reply.Body.String())
	}
	s, err := a.Load()
	if err != nil || len(s.Profiles) != 0 {
		t.Fatalf("authoritative state: %v, %d nodes", err, len(s.Profiles))
	}
	if list := listOf(t, jsonOf(t, client.get("/api/nodes")), "nodes"); len(list) != 0 {
		t.Fatal("deleted node is still shown in web list")
	}
	if _, err = os.Stat(a.profileDir(p.ID)); !os.IsNotExist(err) {
		t.Fatalf("the independent config removal was skipped: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(a.cleanupDir(), p.ID+".json"))
	if err != nil || strings.Contains(string(raw), p.Password) {
		t.Fatalf("cleanup record missing or carries credentials: %v", err)
	}
	// Retrying an unfinished API deletion does not re-apply the config or report failure.
	result = profileDeletion{}
	reply = client.do("DELETE", path, nil)
	if err := json.Unmarshal(reply.Body.Bytes(), &result); err != nil || reply.Code != 200 || result.Count != 0 || len(result.CleanupPending) != 1 || result.CleanupPending[0] != p.ID {
		t.Fatalf("retry of pending cleanup must remain a successful no-op on state: %d %s", reply.Code, reply.Body.String())
	}
	// A new App instance reads the saved intent instead of relying on in-memory pending state.
	reopened := &App{Home: a.Home, BinDir: a.BinDir, ServiceMode: a.ServiceMode, trafficMeter: meter}
	meter.failDelete = false
	found, err := reopened.retryProfileCleanup(p.ID, "node")
	if err != nil || !found || meter.deletes != 3 {
		t.Fatalf("failed to finish pending cleanup: found=%v err=%v calls=%d", found, err, meter.deletes)
	}
	if _, err = reopened.loadProfileCleanup(p.ID); !os.IsNotExist(err) {
		t.Fatalf("stale cleanup marker: %v", err)
	}
	if found, err = reopened.retryProfileCleanup(p.ID, "node"); found || err != nil || meter.deletes != 3 {
		t.Fatalf("cleanup retry is not idempotent: found=%v err=%v calls=%d", found, err, meter.deletes)
	}
	if reply = client.do("DELETE", path, nil); reply.Code != 404 {
		t.Fatalf("fully absent ID must retain the existing API response: %d", reply.Code)
	}
}

func TestProfileDeletionRequiresDurableCleanupRecord(t *testing.T) {
	a, fake, p := trafficTestApp(t)
	meter := &pendingDeleteMeter{fakeMeter: fake}
	a.trafficMeter = meter
	if err := os.WriteFile(a.cleanupDir(), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := a.deleteProfiles([]string{p.ID}, "node")
	if err == nil || result.Count != 0 || meter.deletes != 0 {
		t.Fatalf("deletion committed without a recovery record: %+v err=%v", result, err)
	}
	s, err := a.Load()
	if err != nil || len(s.Profiles) != 1 || s.Profiles[0].ID != p.ID {
		t.Fatalf("attempt changed the state: %v, %d nodes", err, len(s.Profiles))
	}
	if _, err := os.Stat(a.profileDir(p.ID)); err != nil {
		t.Fatalf("attempt removed a live configuration: %v", err)
	}
}

func TestPendingProfileCleanupNeverTouchesActiveProfile(t *testing.T) {
	a, fake, p := trafficTestApp(t)
	meter := &pendingDeleteMeter{fakeMeter: fake}
	a.trafficMeter = meter
	if err := a.recordProfileCleanup(cleanupFromProfile(p, true)); err != nil {
		t.Fatal(err)
	}
	if found, err := a.retryProfileCleanup(p.ID, ""); found || err != nil || meter.deletes != 0 {
		t.Fatalf("a stale marker touched an active profile: found=%v err=%v calls=%d", found, err, meter.deletes)
	}
	if _, err := os.Stat(a.profileDir(p.ID)); err != nil {
		t.Fatalf("active configuration removed: %v", err)
	}
	if ids, err := a.pendingProfileCleanups(); err != nil || len(ids) != 1 || ids[0] != p.ID {
		t.Fatalf("doctor cannot see interrupted deletion: %v %v", ids, err)
	}
	repaired, live, err := a.recoverProfileDeletion(p.ID, "", true)
	if err != nil || !repaired || !live || meter.deletes != 0 {
		t.Fatalf("doctor did not reconcile the saved live node: repaired=%v live=%v err=%v calls=%d", repaired, live, err, meter.deletes)
	}
	if _, err := a.loadProfileCleanup(p.ID); !os.IsNotExist(err) {
		t.Fatalf("reconciled marker remains: %v", err)
	}
}
