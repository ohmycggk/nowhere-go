package veccheck

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func vectorsRoot(t *testing.T) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", "testdata", "vectors"))
}

// TestNW3Corpus validates the exported nw3 conformance corpus against the nw3
// wire codecs. This keeps the corpus honest in CI, independent of nowhere-check.
func TestNW3Corpus(t *testing.T) {
	n, err := CheckNW3Dir(filepath.Join(vectorsRoot(t), "nw3"))
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no nw3 cases checked")
	}
	t.Logf("checked %d nw3 cases", n)
}

func TestNW3ProvenanceRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	for _, name := range nw3ProvenanceFiles {
		body := fmt.Sprintf(`{"upstream_version":%q,"upstream_commit":%q}`,
			nw3UpstreamVersion, nw3UpstreamCommit)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkNW3Provenance(dir); err != nil {
		t.Fatalf("matching provenance rejected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "grade.json"),
		[]byte(`{"upstream_version":"3.5.0","upstream_commit":"stale"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkNW3Provenance(dir); err == nil {
		t.Fatal("mismatched provenance accepted")
	}
}

// TestNW2Corpus validates the legacy nw2 corpus still resolves.
func TestNW2Corpus(t *testing.T) {
	n, err := CheckDir(vectorsRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no nw2 cases checked")
	}
	t.Logf("checked %d nw2 cases", n)
}
