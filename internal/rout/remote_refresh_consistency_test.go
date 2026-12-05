package rout

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/VAR7IANT/Rout/internal/remote"
)

func TestRemoteRefreshDoesNotPublishAfterSourceEdit(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{name: "old response after user agent change"},
		{name: "old error after user agent change", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, src := remoteScene(t, linkVless)
			before, err := os.ReadFile(a.remoteSnapshotPath(src.ID))
			if err != nil {
				t.Fatal(err)
			}
			ua := "Rout test provider variant"
			oldFailure := errors.New("stale provider response")
			a.remoteFetch = func(_ context.Context, _ string, opt remote.FetchOptions) (*remote.Result, error) {
				if opt.UserAgent == ua {
					return &remote.Result{Body: []byte(linkTrojan)}, nil
				}
				if changed, err := a.UpdateRemoteSource(src.ID, RemoteSourcePatch{UserAgent: &ua}); err != nil || changed {
					t.Fatalf("edit user agent: URL changed %t, error %v", changed, err)
				}
				if tc.fail {
					return nil, oldFailure
				}
				return &remote.Result{Body: []byte(linkHy2)}, nil
			}

			if _, err := a.RefreshRemoteSource(context.Background(), src.ID); err == nil {
				t.Fatal("outdated refresh returned success")
			}
			after, err := os.ReadFile(a.remoteSnapshotPath(src.ID))
			if err != nil || string(before) != string(after) {
				t.Fatalf("outdated refresh rewrote the last good snapshot: error %v", err)
			}
			if _, err := a.RefreshRemoteSource(context.Background(), src.ID); err != nil {
				t.Fatalf("refresh using edited source settings: %v", err)
			}
			snap := snapshotOf(t, a, src.ID)
			if len(snap.Nodes) != 1 || snap.Nodes[0].Protocol != "trojan" || snap.Status.State != "ok" {
				t.Fatalf("fresh response was not published: protocol/count/status unexpected")
			}
		})
	}
}
