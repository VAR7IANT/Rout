package rout

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/VAR7IANT/Rout/internal/remote"
)

const (
	backupFormat  = "rout-backup"
	backupVersion = 2
	backupMaxSize = 24 << 20

	// Snapshots are disposable caches. Keep their input and JSON decoding budgets
	// below the restore limit, leaving space for source definitions and live state.
	backupSnapshotMaxFile  = 4 << 20
	backupSnapshotMaxTotal = 12 << 20
	backupSnapshotMaxCount = maxRemoteSources
	// Byte limits alone do not bound decoded memory: a compact array of empty
	// objects, for example, can expand into a large slice of remote.Node structs.
	backupSnapshotMaxStructure = 96 << 10
	// Imported YAML has a nesting limit of 20; allow overhead for the snapshot
	// wrapper, without letting deeply nested JSON inflate pretty output.
	backupSnapshotMaxDepth = 32
)

// BackupBundle is the full backup written by the panel (and `rout backup --full`): the state
// exactly as `rout backup` writes it, plus the third-party sources and their last good data.
//
// It contains the URLs of third-party subscriptions, which usually embed an access key, so the
// file is as sensitive as a password: it is created 0600 and the panel asks for the password
// before it hands one out. It never contains the panel password hash or any session.
type BackupBundle struct {
	Format      string          `json:"format"`
	Version     int             `json:"version"`
	RoutVersion string          `json:"rout_version"`
	CreatedAt   time.Time       `json:"created_at"`
	State       json.RawMessage `json:"state"`
	Remote      *RemoteBackup   `json:"remote,omitempty"`
}

type RemoteBackup struct {
	Sources   []RemoteSource             `json:"sources"`
	Snapshots map[string]*RemoteSnapshot `json:"snapshots,omitempty"`
	// SnapshotsOmitted is set when the imported node lists were left out to keep the file
	// restorable; the sources themselves are complete and a refresh brings the nodes back.
	SnapshotsOmitted bool `json:"snapshots_omitted,omitempty"`
}

// BackupBundle collects the current state and sources.
func (a *App) BackupBundle(now time.Time) (BackupBundle, error) {
	s, e := a.Load()
	if e != nil {
		return BackupBundle{}, e
	}
	sb, e := JSON(s)
	if e != nil {
		return BackupBundle{}, e
	}
	cfg, e := a.loadRemoteConfig()
	if e != nil {
		return BackupBundle{}, e
	}
	b := BackupBundle{Format: backupFormat, Version: backupVersion, RoutVersion: Version, CreatedAt: now.UTC(), State: sb}
	if len(cfg.Sources) > 0 {
		rb := &RemoteBackup{Sources: cfg.Sources}
		rb.Snapshots, rb.SnapshotsOmitted = a.backupSnapshots(cfg.Sources)
		b.Remote = rb
	}
	return b, nil
}

// backupSnapshots reads only files known to the current source configuration.
func (a *App) backupSnapshots(sources []RemoteSource) (map[string]*RemoteSnapshot, bool) {
	if len(sources) > backupSnapshotMaxCount {
		return nil, true
	}
	out := make(map[string]*RemoteSnapshot)
	remaining := int64(backupSnapshotMaxTotal)
	structure := backupSnapshotMaxStructure
	for _, src := range sources {
		if !idPattern.MatchString(src.ID) {
			return nil, true
		}
		raw, err := readBackupSnapshot(a.remoteSnapshotPath(src.ID), min(backupSnapshotMaxFile, remaining))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, true
		}
		remaining -= int64(len(raw))
		var ok bool
		structure, ok = backupSnapshotStructureRemaining(raw, structure)
		if !ok {
			return nil, true
		}
		var snap RemoteSnapshot
		if err = json.Unmarshal(raw, &snap); err != nil || snap.SourceID != src.ID ||
			len(snap.Nodes) > remote.MaxNodes || len(snap.Issues) > maxRemoteIssues {
			return nil, true
		}
		out[src.ID] = &snap
	}
	return out, false
}

func readBackupSnapshot(path string, limit int64) ([]byte, error) {
	// Open without following symlinks or waiting on a FIFO. Stat the opened file
	// to check its actual type and size, then cap reads even if it grows.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("backup snapshot is not a regular file within its size budget")
	}
	return readBackupSnapshotBytes(f, limit)
}

func readBackupSnapshotBytes(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("backup snapshot exceeded its read budget")
	}
	return raw, nil
}

// Count container openings and entry separators outside strings before decoding.
// Malformed JSON is subsequently rejected by encoding/json within this budget.
func backupSnapshotStructureRemaining(raw []byte, budget int) (int, bool) {
	var quoted, escaped bool
	depth := 0
	for _, c := range raw {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > backupSnapshotMaxDepth {
				return 0, false
			}
			budget--
		case '}', ']':
			depth--
		case ',':
			budget--
		}
		if budget < 0 {
			return 0, false
		}
	}
	return budget, true
}

// EncodeBackup serializes a full backup and guarantees that the result is within what
// ParseBackup and the restore endpoint accept. Imported node lists can be large; when the
// whole bundle would be too big they are left out (they are re-created by the next refresh)
// and the bundle says so. If even the state and source definitions do not fit, the backup is
// refused instead of producing a file that no restore path could read.
func (a *App) EncodeBackup(now time.Time) ([]byte, error) {
	b, e := a.BackupBundle(now)
	if e != nil {
		return nil, e
	}
	raw, e := json.MarshalIndent(b, "", "  ")
	if e != nil {
		return nil, e
	}
	if len(raw)+1 > backupMaxSize && b.Remote != nil && len(b.Remote.Snapshots) > 0 {
		b.Remote.Snapshots, b.Remote.SnapshotsOmitted = nil, true
		if raw, e = json.MarshalIndent(b, "", "  "); e != nil {
			return nil, e
		}
	}
	if len(raw)+1 > backupMaxSize {
		return nil, fmt.Errorf("备份超过 %d MiB 的恢复上限，无法生成可恢复的备份；请先删除不用的订阅源", backupMaxSize>>20)
	}
	return append(raw, '\n'), nil
}

// WriteBackupBundle writes the bundle to path with mode 0600.
func (a *App) WriteBackupBundle(path string, now time.Time) error {
	raw, e := a.EncodeBackup(now)
	if e != nil {
		return e
	}
	return AtomicWrite(path, raw, 0600)
}

// parsedBackup is a decoded and validated backup, ready to compare or apply.
type parsedBackup struct {
	Full    bool
	State   State
	Remote  remoteConfig
	Snaps   map[string]*RemoteSnapshot
	Created time.Time
	Version string
	// SnapshotsOmitted: the backup holds source definitions only; sources need a refresh.
	SnapshotsOmitted bool
}

// ParseBackup accepts both formats: a v0.5.0 bundle and the plain state file that every
// earlier version (and `rout backup`) writes.
func ParseBackup(raw []byte) (*parsedBackup, error) {
	if len(raw) == 0 || len(raw) > backupMaxSize {
		return nil, errors.New("备份文件为空或过大")
	}
	var probe struct {
		Format string `json:"format"`
	}
	_ = json.Unmarshal(raw, &probe)
	if probe.Format == "" {
		st, e := DecodeState(raw)
		if e != nil {
			return nil, e
		}
		return &parsedBackup{State: st}, nil
	}
	if probe.Format != backupFormat {
		return nil, errors.New("不是 Rout 备份文件")
	}
	var b BackupBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	if e := dec.Decode(&b); e != nil {
		return nil, errors.New("备份文件无效")
	}
	if b.Version < 1 || b.Version > backupVersion {
		return nil, errors.New("备份来自更新版本的 Rout，无法恢复")
	}
	st, e := DecodeState(b.State)
	if e != nil {
		return nil, e
	}
	omitted := b.Remote != nil && b.Remote.SnapshotsOmitted
	out := &parsedBackup{Full: true, State: st, Created: b.CreatedAt, Version: b.RoutVersion, Remote: remoteConfig{Schema: remoteSchema, Sources: []RemoteSource{}}, Snaps: map[string]*RemoteSnapshot{}, SnapshotsOmitted: omitted}
	if b.Remote != nil {
		out.Remote.Sources = b.Remote.Sources
		if e := out.Remote.validate(); e != nil {
			return nil, e
		}
		for id, snap := range b.Remote.Snapshots {
			if _, ok := out.Remote.find(id); !ok || snap == nil || snap.SourceID != id {
				return nil, errors.New("备份中的订阅源数据与来源不一致")
			}
			out.Snaps[id] = snap
		}
	}
	// Aggregates must not point at sources the backup does not contain.
	for _, sub := range st.Subscriptions {
		for _, it := range sub.Items {
			if it.Kind == itemRemote {
				if _, ok := out.Remote.find(it.SourceID); !ok {
					return nil, fmt.Errorf("聚合订阅「%s」引用了备份中不存在的订阅源", sub.Name)
				}
			}
		}
	}
	return out, nil
}

// RestorePlan summarises what restoring a backup would change.
type RestorePlan struct {
	Full     bool     `json:"full"`
	Created  string   `json:"created_at,omitempty"`
	Version  string   `json:"rout_version,omitempty"`
	Nodes    DiffSet  `json:"nodes"`
	Relays   DiffSet  `json:"relays"`
	Exits    DiffSet  `json:"exits"`
	Subs     DiffSet  `json:"subscriptions"`
	Sources  DiffSet  `json:"sources"`
	Warnings []string `json:"warnings"`
}

type DiffSet struct {
	Now     int      `json:"now"`
	Backup  int      `json:"backup"`
	Removed []string `json:"removed"` // names that exist now but not in the backup
	Added   []string `json:"added"`
}

func diffNames(now, then []string) DiffSet {
	have, want := map[string]bool{}, map[string]bool{}
	for _, n := range now {
		have[n] = true
	}
	for _, n := range then {
		want[n] = true
	}
	d := DiffSet{Now: len(now), Backup: len(then), Removed: []string{}, Added: []string{}}
	for _, n := range now {
		if !want[n] {
			d.Removed = append(d.Removed, n)
		}
	}
	for _, n := range then {
		if !have[n] {
			d.Added = append(d.Added, n)
		}
	}
	sort.Strings(d.Removed)
	sort.Strings(d.Added)
	return d
}

func profileNames(s State, kind string) []string {
	var out []string
	for _, p := range s.Profiles {
		if p.Kind == kind {
			out = append(out, p.ID+"|"+p.Name)
		}
	}
	return out
}

func stripIDs(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		if j := strings.IndexByte(n, '|'); j >= 0 {
			n = n[j+1:]
		}
		out[i] = n
	}
	return out
}

func idDiff(now, then []string) DiffSet {
	d := diffNames(now, then)
	d.Removed, d.Added = stripIDs(d.Removed), stripIDs(d.Added)
	return d
}

// PlanRestore compares a backup with the current configuration without changing anything.
func (a *App) PlanRestore(p *parsedBackup) (RestorePlan, error) {
	cur, e := a.Load()
	if e != nil {
		return RestorePlan{}, e
	}
	plan := RestorePlan{Full: p.Full, Version: p.Version, Warnings: []string{}}
	if !p.Created.IsZero() {
		plan.Created = p.Created.Format(time.RFC3339)
	}
	plan.Nodes = idDiff(profileNames(cur, "node"), profileNames(p.State, "node"))
	plan.Relays = idDiff(profileNames(cur, "relay"), profileNames(p.State, "relay"))
	var ce, pe []string
	for _, x := range cur.Exits {
		ce = append(ce, x.ID+"|"+x.Name)
	}
	for _, x := range p.State.Exits {
		pe = append(pe, x.ID+"|"+x.Name)
	}
	plan.Exits = idDiff(ce, pe)
	var cs, ps []string
	for _, x := range cur.Subscriptions {
		cs = append(cs, x.ID+"|"+x.Name)
	}
	for _, x := range p.State.Subscriptions {
		ps = append(ps, x.ID+"|"+x.Name)
	}
	plan.Subs = idDiff(cs, ps)
	var cr, pr []string
	if cfg, er := a.loadRemoteConfig(); er == nil {
		for _, x := range cfg.Sources {
			cr = append(cr, x.ID+"|"+x.Name)
		}
	}
	for _, x := range p.Remote.Sources {
		pr = append(pr, x.ID+"|"+x.Name)
	}
	plan.Sources = idDiff(cr, pr)
	if p.SnapshotsOmitted {
		plan.Warnings = append(plan.Warnings, "snapshots_omitted")
	}
	if !p.Full {
		plan.Warnings = append(plan.Warnings, "plain_state_backup")
		if len(cr) > 0 {
			plan.Warnings = append(plan.Warnings, "sources_kept")
		}
	}
	for _, x := range p.State.Subscriptions {
		for _, it := range x.Items {
			if it.Kind == itemRemote && !p.Full {
				plan.Warnings = append(plan.Warnings, "aggregate_without_sources")
				return plan, nil
			}
		}
	}
	return plan, nil
}

// RestoreBackup applies a parsed backup. The configuration goes through the same checks as
// `rout restore` (a backup may not drop a node or subscription that carries a quota), and the
// sources are replaced only afterwards, so a refused restore changes nothing.
func (a *App) RestoreBackup(p *parsedBackup) error {
	old, e := a.Load()
	if e != nil {
		return e
	}
	next := p.State
	for _, pr := range old.Profiles {
		if pr.trafficPolicy().LimitBytes > 0 {
			if _, er := Find(next, pr.ID); er != nil {
				return errors.New("备份缺少有限额节点，请先显式取消限额或删除节点")
			}
		}
	}
	for _, sub := range old.Subscriptions {
		if sub.Plan != nil && sub.Plan.LimitBytes > 0 {
			if _, er := findSubscription(next, sub.ID); er != nil {
				return errors.New("备份缺少有流量额度的订阅，请先清除其额度或删除订阅")
			}
		}
	}
	if p.Full {
		// Refuse before anything is committed if the sources could not be written back and
		// read again. Later disk errors still need a separate recovery step.
		rc := p.Remote
		rc.Schema = remoteSchema
		if er := rc.validate(); er != nil {
			return er
		}
		if _, er := encodeRemoteConfig(rc, 0); er != nil {
			return er
		}
	}
	if p.Full {
		// A full restore must not proceed without a readable recovery copy of
		// the source definitions it will overwrite.
		f, er := os.OpenFile(a.remoteConfigPath(), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if er == nil {
			info, statErr := f.Stat()
			if statErr != nil || !info.Mode().IsRegular() {
				f.Close()
				return fmt.Errorf("sources before restore is not a readable regular file")
			}
			cur, readErr := readAllLimit(f, remoteRecoverBytes)
			closeErr := f.Close()
			if er := errors.Join(readErr, closeErr); er != nil {
				return fmt.Errorf("read sources before restore: %w", er)
			}
			if er := AtomicWrite(a.remotePath("sources.json.pre-restore"), cur, 0600); er != nil {
				return fmt.Errorf("save sources before restore: %w", er)
			}
		} else if !errors.Is(er, os.ErrNotExist) {
			return fmt.Errorf("open sources before restore: %w", er)
		}
	}
	if e = a.Commit(old, next, true); e != nil {
		return e
	}
	if !p.Full {
		return nil
	}
	if e = a.mutateRemote(func(c *remoteConfig) error {
		*c = p.Remote
		c.Schema = remoteSchema
		return nil
	}); e != nil {
		return e
	}
	for _, src := range p.Remote.Sources {
		snap := p.Snaps[src.ID]
		if snap == nil {
			// No imported data came with this source: drop whatever the current installation
			// cached for the same ID (it may come from a URL the backup does not know), so
			// nothing fetched from another definition is exported under the restored one.
			snap = &RemoteSnapshot{SourceID: src.ID, Nodes: []remote.Node{}, Status: RemoteStatus{State: "never"}}
			if src.Kind == sourceKindStatic {
				// A pasted source has no URL to refresh from: its content is the data. Parse it
				// again so it keeps exporting after the restore.
				if parsed, er := remote.Parse([]byte(src.Content)); er == nil && len(parsed.Nodes) > 0 {
					snap = snapshotFrom(src.ID, parsed, nil, "", a.webNow())
				}
			}
		}
		if e = a.saveRemoteSnapshot(snap); e != nil {
			return e
		}
	}
	// Snapshots of sources that no longer exist are removed on the next scheduler pass.
	a.gcRemoteSnapshots()
	return nil
}

// PermissionCheck is one path whose mode was verified.
type PermissionCheck struct {
	Path     string `json:"path"`
	Mode     string `json:"mode"`
	Expected string `json:"expected"`
	OK       bool   `json:"ok"`
}

// CheckPermissions verifies that Rout's private files are not readable by other users.
func (a *App) CheckPermissions() []PermissionCheck {
	var out []PermissionCheck
	check := func(path string, dir bool) {
		st, e := os.Stat(path)
		if e != nil {
			return
		}
		mode := st.Mode().Perm()
		want := os.FileMode(0600)
		if dir {
			want = 0700
		}
		rel, er := filepath.Rel(a.Home, path)
		if er != nil || strings.HasPrefix(rel, "..") {
			rel = filepath.Base(path)
		}
		if rel == "." {
			rel = "(home)"
		}
		out = append(out, PermissionCheck{Path: rel, Mode: fmt.Sprintf("%04o", mode), Expected: fmt.Sprintf("%04o", want), OK: mode&0o077 == 0})
	}
	check(a.Home, true)
	for _, f := range []string{"state.json", "web.json", "traffic.json", "settings.json"} {
		check(filepath.Join(a.Home, f), false)
	}
	check(filepath.Join(a.Home, "secrets"), true)
	check(a.subscriptionTokensPath(), false)
	check(a.remotePath(), true)
	check(a.remoteConfigPath(), false)
	check(a.remotePath("data"), true)
	if ents, e := os.ReadDir(a.remotePath("data")); e == nil {
		for _, ent := range ents {
			if strings.HasSuffix(ent.Name(), ".json") {
				check(filepath.Join(a.remotePath("data"), ent.Name()), false)
			}
		}
	}
	return out
}

// FixPermissions tightens anything CheckPermissions flagged.
func (a *App) FixPermissions() int {
	n := 0
	for _, c := range a.CheckPermissions() {
		if c.OK {
			continue
		}
		path := filepath.Join(a.Home, c.Path)
		if c.Path == "(home)" {
			path = a.Home
		}
		mode := os.FileMode(0600)
		if c.Expected == "0700" {
			mode = 0700
		}
		if os.Chmod(path, mode) == nil {
			n++
		}
	}
	return n
}
