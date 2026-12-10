// jade:ring local

package sessionupload

import (
	"encoding/json"
	"os"
	"testing"
)

// The platform's test (judge-api/pkg/agentsessions
// TestRemoteRepositoryAgreesWithTheClientVectors) reads the same file.
func TestRemoteRepositoryMatchesThePlatformVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/remote-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Remote string `json:"remote"`
			Want   string `json:"want"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Cases) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, c := range v.Cases {
		if got := RemoteRepository(c.Remote); got != c.Want {
			t.Errorf("RemoteRepository(%q) = %q, want %q", c.Remote, got, c.Want)
		}
	}
}
