package rout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type profileDeletion struct {
	Count          int      `json:"count"`
	CleanupPending []string `json:"cleanup_pending,omitempty"`
}

// Only the fields required by the traffic meter are retained, never connection credentials.
type profileCleanup struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Port        int            `json:"port"`
	Listen      string         `json:"listen"`
	Protocol    string         `json:"protocol"`
	Network     string         `json:"network"`
	InboundMode string         `json:"inbound_mode"`
	Traffic     *TrafficPolicy `json:"traffic,omitempty"`
	Meter       bool           `json:"meter"`
}

func cleanupFromProfile(p Profile, meter bool) profileCleanup {
	return profileCleanup{ID: p.ID, Kind: p.Kind, Port: p.Port, Listen: p.Listen, Protocol: p.Protocol, Network: p.Network, InboundMode: p.InboundMode, Traffic: p.Traffic, Meter: meter}
}

func (a *App) cleanupDir() string { return filepath.Join(a.Home, "pending-profile-cleanup") }

func (a *App) recordProfileCleanup(entry profileCleanup) error {
	if !idPattern.MatchString(entry.ID) {
		return errors.New("invalid cleanup ID")
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return AtomicWrite(filepath.Join(a.cleanupDir(), entry.ID+".json"), data, 0600)
}

func (a *App) loadProfileCleanup(id string) (profileCleanup, error) {
	var entry profileCleanup
	if !idPattern.MatchString(id) {
		return entry, errors.New("invalid cleanup ID")
	}
	f, err := os.OpenFile(filepath.Join(a.cleanupDir(), id+".json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return entry, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return entry, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return entry, errors.New("invalid cleanup file type or size")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return entry, err
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &entry) != nil || entry.ID != id ||
		(entry.Kind != "node" && entry.Kind != "relay") || entry.Port < 1 || entry.Port > 65535 {
		return profileCleanup{}, errors.New("invalid cleanup record")
	}
	if entry.Traffic != nil {
		if err := entry.Traffic.Validate(); err != nil {
			return profileCleanup{}, errors.New("invalid traffic policy in cleanup record")
		}
	}
	return entry, nil
}

// runProfileCleanup must run under the state lock and only for an unreferenced ID.
// Both cleanup steps are attempted. Remove the recovery record only on total success.
func (a *App) runProfileCleanup(entry profileCleanup) error {
	var meterErr error
	if entry.Meter {
		p := Profile{ID: entry.ID, Kind: entry.Kind, Port: entry.Port, Listen: entry.Listen, Protocol: entry.Protocol, Network: entry.Network, InboundMode: entry.InboundMode, Traffic: entry.Traffic}
		meterErr = a.removeTraffic(p)
	}
	dirErr := os.RemoveAll(a.profileDir(entry.ID))
	if err := errors.Join(meterErr, dirErr); err != nil {
		return err
	}
	return a.clearProfileCleanup(entry.ID)
}

func (a *App) clearProfileCleanup(id string) error {
	if err := os.Remove(filepath.Join(a.cleanupDir(), id+".json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// A marker the filesystem cannot clear is harmless: retries verify state.json first.
func (a *App) clearRolledBackCleanups(entries []profileCleanup) error {
	var errs []error
	for _, entry := range entries {
		if err := a.clearProfileCleanup(entry.ID); err != nil {
			errs = append(errs, fmt.Errorf("cannot clear rolled back cleanup record for %s: %w", entry.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (a *App) retryProfileCleanup(id, kind string) (bool, error) {
	found, _, err := a.recoverProfileDeletion(id, kind, false)
	return found, err
}

// recoverProfileDeletion reconciles the journal with the authoritative state under
// the usual configuration lock. Only explicit doctor repair may touch an active ID.
func (a *App) recoverProfileDeletion(id, kind string, repairLive bool) (found, live bool, err error) {
	unlock, err := a.lock()
	if err != nil {
		return false, false, err
	}
	defer unlock()
	state, err := a.Load()
	if err != nil {
		return false, false, err
	}
	entry, err := a.loadProfileCleanup(id)
	if os.IsNotExist(err) {
		return false, false, nil
	}
	if err != nil {
		return true, false, err
	}
	if kind != "" && kind != entry.Kind {
		return false, false, nil
	}
	if current, findErr := Find(state, id); findErr == nil {
		if !repairLive {
			return false, true, nil
		}
		// A stop/disable may have happened before a crash but state.json still
		// names the node. Reinstall its CURRENT desired service, never remove
		// its configuration/rules or use the historical marker to start it.
		// setServiceMode preserves the quota pause and the unit's start guard.
		if err := a.setServiceMode(current, current.Enabled, false); err != nil {
			return true, true, err
		}
		return true, true, a.clearProfileCleanup(id)
	}
	return true, false, a.runProfileCleanup(entry)
}

func (a *App) pendingProfileCleanups() ([]string, error) {
	files, err := os.ReadDir(a.cleanupDir())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, file := range files {
		id := file.Name()
		if file.IsDir() || filepath.Ext(id) != ".json" {
			continue
		}
		id = id[:len(id)-len(".json")]
		if idPattern.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (u *UI) showProfileCleanup(result profileDeletion) {
	for _, id := range result.CleanupPending {
		u.warn(fmt.Sprintf(u.a.T("对象 %s 已删除，但清理待完成；运行 rout doctor --fix"), id))
	}
}
