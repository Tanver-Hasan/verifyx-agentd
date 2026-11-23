//go:build windows

package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile/localfiletest"
)

// A secret file and a bind password file that BUILTIN\Users can read are
// warnings whose hint is the exact icacls command that restricts them.
func TestFileAccessWarnsWithIcaclsOnWindows(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	me := localfiletest.CurrentUserSID(t)
	r := fileAccessCheckFor(t, dir, state)
	want := `icacls "` + state + `" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *` + me + `:F /remove *S-1-5-32-545`
	if r.Status != StatusWarn || !strings.Contains(r.Detail, "Users") || !strings.HasSuffix(r.Hint, want) {
		t.Fatalf("report = %+v\nwant hint ending %s", r, want)
	}
}

func fileAccessCheckFor(t *testing.T, dir, state string) Report {
	t.Helper()
	return byName(Run(context.Background(), Options{SkipEgress: true, StateDir: dir, StatePath: state}))["file_access:state.json"]
}
