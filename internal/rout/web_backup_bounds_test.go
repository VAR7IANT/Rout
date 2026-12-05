package rout

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupSnapshotRejectsLargeAndNonRegularFiles(t *testing.T) {
	a, _, source := remoteScene(t, linkList(linkVless, linkTrojan))
	snapshot := a.remoteSnapshotPath(source.ID)
	initial, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "previous.json")
	if err := a.WriteBackupBundle(backup, time.Now()); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		set  func() error
	}{
		{"large sparse cache", func() error { return os.Truncate(snapshot, 1<<30) }},
		{"cache is a symbolic link", func() error {
			if err := os.Remove(snapshot); err != nil {
				return err
			}
			return os.Symlink(backup, snapshot)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(snapshot, initial, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.set(); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := a.EncodeBackup(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParseBackup(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !p.SnapshotsOmitted || len(p.Snaps) != 0 || len(p.Remote.Sources) != 1 || p.Remote.Sources[0].ID != source.ID {
				t.Fatal("expected a restorable source-only backup")
			}
			after, err := os.Lstat(snapshot)
			if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() {
				t.Fatalf("backup modified the source cache: %v", err)
			}
			stillOld, err := os.ReadFile(backup)
			if err != nil || !bytes.Equal(old, stillOld) {
				t.Fatalf("backup modified the historical file: %v", err)
			}
		})
	}
}

func TestBackupSnapshotsEnforceCumulativeByteAndCountLimits(t *testing.T) {
	a := testApp(t)
	var sources []RemoteSource
	dir := a.remotePath("data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("%012x", i)
		sources = append(sources, RemoteSource{ID: id})
		json := fmt.Sprintf(`{"source_id":%q,"nodes":[]}`, id)
		padding := bytes.Repeat([]byte(" "), backupSnapshotMaxFile-len(json))
		if err := os.WriteFile(a.remoteSnapshotPath(id), append([]byte(json), padding...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if snapshots, omitted := a.backupSnapshots(sources[:3]); omitted || len(snapshots) != 3 {
		t.Fatal("three individually valid files should fit exactly in the total budget")
	}
	if snapshots, omitted := a.backupSnapshots(sources); !omitted || len(snapshots) != 0 {
		t.Fatal("reading beyond the cumulative limit should omit the snapshots")
	}
	if snapshots, omitted := a.backupSnapshots(make([]RemoteSource, backupSnapshotMaxCount+1)); !omitted || len(snapshots) != 0 {
		t.Fatal("source count limit did not reject an excessive candidate set")
	}
}

func TestBackupSnapshotReadCapsGrowth(t *testing.T) {
	const limit = 64
	r := strings.NewReader(strings.Repeat("x", limit+100))
	if raw, err := readBackupSnapshotBytes(r, limit); err == nil || len(raw) != 0 || r.Size()-int64(r.Len()) != limit+1 {
		t.Fatalf("the growing file should consume only the budget and one byte: %d, %v", len(raw), err)
	}
	r = strings.NewReader(strings.Repeat("x", limit))
	if raw, err := readBackupSnapshotBytes(r, limit); err != nil || len(raw) != limit {
		t.Fatalf("the exact limit should be accepted: %d, %v", len(raw), err)
	}
}

func TestBackupSnapshotStructureIsBoundedBeforeDecode(t *testing.T) {
	valid := []byte(`{"notes":["{[,]}", "\"quoted\" and \\\\ text"]}`)
	if remaining, ok := backupSnapshotStructureRemaining(valid, 3); !ok || remaining != 0 {
		t.Fatalf("quoted punctuation changed structural accounting: %d %v", remaining, ok)
	}
	dense := []byte("[" + strings.Repeat("{},", backupSnapshotMaxStructure) + "{}]")
	if _, ok := backupSnapshotStructureRemaining(dense, backupSnapshotMaxStructure); ok {
		t.Fatal("dense JSON did not hit structural limit")
	}
	deep := []byte(strings.Repeat("[", backupSnapshotMaxDepth+1) + "null" + strings.Repeat("]", backupSnapshotMaxDepth+1))
	if _, ok := backupSnapshotStructureRemaining(deep, backupSnapshotMaxStructure); ok {
		t.Fatal("deep JSON did not hit nesting limit")
	}
}
