package rout

import (
	"os"
	"strings"
	"testing"
)

func TestRestoreAbortsWhenSourceRecoveryCopyCannotBeWritten(t *testing.T) {
	a := testApp(t)
	if _, e := a.AddRemoteSource(RemoteSourceSpec{Name: "original", Enabled: true, Content: linkVless}); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(a.remotePath("sources.json.pre-restore"), 0700); e != nil {
		t.Fatal(e)
	}
	st, e := a.Load()
	if e != nil {
		t.Fatal(e)
	}
	e = a.RestoreBackup(&parsedBackup{Full: true, State: st, Remote: remoteConfig{Schema: remoteSchema}})
	if e == nil || !strings.Contains(e.Error(), "save sources before restore") {
		t.Fatalf("restore failed to report preflight error: %v", e)
	}
	sources, e := a.RemoteSources()
	if e != nil || len(sources) != 1 || sources[0].Name != "original" {
		t.Fatalf("existing sources changed: %v", e)
	}
}
