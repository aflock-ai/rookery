// jade:ring local
package auth

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// jade (the judge monorepo's internal tooling) reads this store to exchange
// the agent identity for AWS credentials, and cannot import this internal
// package, so it re-declares the reader. It drifted once (judge#16880): this
// writer moved to list slots and jade kept decoding a map. These goldens are
// the bytes SaveAgent writes in each format; jade's tests read the same files
// (jade/cmd/agent_aws_store_test.go). A change to the on-disk shape fails
// here first; regenerate with CILOCK_UPDATE_JADE_GOLDEN=1 and jade's reader
// is then tested against the new bytes.
const jadeGoldenDir = "testdata/jade-agentstore"

func goldenAgent(id string, enrolled time.Time) AgentCredential {
	return AgentCredential{
		EnrolledAt:        enrolled,
		PlatformURL:       "https://platform.example.com",
		TenantID:          "tenant-fixture",
		AgentID:           id,
		RefreshCredential: "fixture-refresh-" + id,
		TrustDomain:       "platform.example.com",
		ExpiresAt:         time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestAgentStoreWriterMatchesJadeGoldens(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		file  string
		write func(t *testing.T)
	}{
		{"v1.json", func(t *testing.T) {
			require.NoError(t, SaveAgent(goldenAgent("agent-v1", t0)))
		}},
		{"v2.json", func(t *testing.T) {
			_, err := MigrateAgentStore()
			require.NoError(t, err)
			require.NoError(t, SaveAgent(goldenAgent("agent-v2-old", t0)))
			require.NoError(t, SaveAgent(goldenAgent("agent-v2-new", t0.Add(time.Hour))))
		}},
		{"v3.json", func(t *testing.T) {
			dev := goldenAgent("agent-v3-device", t0.Add(2*time.Hour))
			dev.RefreshCredential = ""
			dev.CredentialKind = CredentialKindDeviceKey
			dev.DeviceKeyThumbprint = "fixture-thumbprint"
			require.NoError(t, SaveAgent(dev))
			require.NoError(t, SaveAgent(goldenAgent("agent-v3-bearer", t0)))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			isolateConfig(t)
			tc.write(t)
			path, err := AgentStorePath()
			require.NoError(t, err)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			golden := filepath.Join(jadeGoldenDir, tc.file)
			if os.Getenv("CILOCK_UPDATE_JADE_GOLDEN") == "1" {
				require.NoError(t, os.MkdirAll(jadeGoldenDir, 0o755))
				require.NoError(t, os.WriteFile(golden, got, 0o644))
			}
			want, err := os.ReadFile(golden)
			require.NoError(t, err)
			require.Equal(t, string(want), string(got),
				"the agent store's on-disk bytes changed; jade reads them (judge#16880). Regenerate with CILOCK_UPDATE_JADE_GOLDEN=1 and make jade/cmd/agent_aws.go read the new shape")
		})
	}
}
