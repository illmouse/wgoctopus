package manager

import (
	"errors"
	"os"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func TestDeviceAuthoritativelyAbsent(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name       string
		processes  []daemon.ProcessSnapshot
		linkExists bool
		linkErr    error
		statErr    error
		socketErr  error
		want       bool
	}{
		{name: "absent", socketErr: os.ErrNotExist, want: true},
		{name: "managed entry", processes: []daemon.ProcessSnapshot{{Name: "wg0"}}, socketErr: os.ErrNotExist},
		{name: "foreign link", linkExists: true, socketErr: os.ErrNotExist},
		{name: "link unavailable", linkErr: errors.New("unavailable"), socketErr: os.ErrNotExist},
		{name: "directory unavailable", statErr: os.ErrPermission, socketErr: os.ErrNotExist},
		{name: "socket unavailable", socketErr: os.ErrPermission},
		{name: "foreign socket"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			observe := func(string) (netsetup.LinkSnapshot, bool, error) {
				return netsetup.LinkSnapshot{}, tc.linkExists, tc.linkErr
			}
			stat := func(string) (os.FileInfo, error) {
				if tc.statErr != nil {
					return nil, tc.statErr
				}
				return os.Stat(dir)
			}
			lstat := func(string) (os.FileInfo, error) { return nil, tc.socketErr }
			if got := deviceAuthoritativelyAbsent("wg0", dir, tc.processes, observe, stat, lstat); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
