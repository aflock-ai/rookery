// jade:ring local

package nodetpm

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// setLockoutParameters runs TPM2_DictionaryAttackParameters with an empty
// lockoutAuth, which go-tpm v0.9.8 has no command struct for. maxTries 1 makes
// the first failed authorization lock the TPM out, and the recovery time keeps
// it there for the test.
func setLockoutParameters(t *testing.T, tpm transport.TPM, maxTries, recoverySeconds uint32) {
	t.Helper()
	simulatorOnly(t) // one try and an hour of recovery, left on a real TPM
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 0) // size, set below
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCDictionaryAttackParameters))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRHLockout))
	cmd = binary.BigEndian.AppendUint32(cmd, 9) // authorization area: one password session
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRSPW))
	cmd = binary.BigEndian.AppendUint16(cmd, 0) // nonce
	cmd = append(cmd, 0)                        // session attributes
	cmd = binary.BigEndian.AppendUint16(cmd, 0) // empty password
	cmd = binary.BigEndian.AppendUint32(cmd, maxTries)
	cmd = binary.BigEndian.AppendUint32(cmd, recoverySeconds)
	cmd = binary.BigEndian.AppendUint32(cmd, recoverySeconds) // lockoutRecovery
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	rsp, err := tpm.Send(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10])); rc != tpm2.TPMRCSuccess {
		t.Fatalf("DictionaryAttackParameters: %v", rc)
	}
}

// A12 (#18055): every unclean restart of a machine counts as one failed
// authorization, and once the TPM is in dictionary-attack lockout it refuses
// any key that is DA-protected. The agent and node keys have an empty
// authValue, so DA protection guards no secret; it only lets reboots lock a
// long-lived agent out. Keys cilock makes are noDA, and a key made before that
// gets a refusal a person can act on.
func TestLockoutStillSignsWithCilockKeys(t *testing.T) {
	simulatorOnly(t) // it also spends a failed authorization on purpose
	tpm := openTestTPM(t)
	srk := must(CreateSRK(tpm))(t)
	old := SigningKeyTemplate()
	old.ObjectAttributes.NoDA = false
	oldKey := must(Load(tpm, srk, must(CreateKey(tpm, srk, old))(t)))(t)
	newKey := must(Load(tpm, srk, must(CreateKey(tpm, srk, SigningKeyTemplate()))(t)))(t)
	Flush(tpm, srk)

	setLockoutParameters(t, tpm, 1, 3600)
	d := sha256.Sum256([]byte("exchange nonce"))
	// One failed authorization on a DA-protected key: what an unclean
	// shutdown also costs.
	if _, err := (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: oldKey.Handle, Name: oldKey.Name, Auth: tpm2.PasswordAuth([]byte("wrong"))},
		Digest:     tpm2.TPM2BDigest{Buffer: d[:]},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(Retrying(tpm)); !errors.Is(err, tpm2.TPMRCAuthFail) {
		t.Fatalf("a wrong password: got %v, want TPM_RC_AUTH_FAIL", err)
	}

	_, err := Sign(tpm, oldKey, d[:])
	if !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("DA-protected key in lockout: got %v, want TPM_RC_LOCKOUT", err)
	}
	for _, want := range []string{"dictionary-attack lockout", "tpm2_dictionarylockout --clear-lockout", "unclean shutdown"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("lockout refusal %q does not say %q", err, want)
		}
	}
	if _, err := Sign(tpm, newKey, d[:]); err != nil {
		t.Fatalf("a cilock key refused in lockout: %v", err)
	}
}

func TestEveryCilockKeyTemplateIsNoDA(t *testing.T) {
	for name, tmpl := range map[string]tpm2.TPMTPublic{"ak": AKTemplate(), "signing key": SigningKeyTemplate()} {
		if !tmpl.ObjectAttributes.NoDA {
			t.Errorf("%s template is DA-protected", name)
		}
	}
}
