// jade:ring local

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/material"
)

// The upload trust warning (#25156): cilock asks on the collection upload,
// and on REJECTED names what to add from the envelope it signed.

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func issueCert(t *testing.T, cn string, parent *testCert, ca bool) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true,
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func rejected() *archivista.UploadTrust {
	return &archivista.UploadTrust{Version: archivista.UploadTrustVersion, State: archivista.UploadTrustRejected}
}

func TestUploadTrustReport_RawKeyNamesItsKeyID(t *testing.T) {
	env := dsse.Envelope{Signatures: []dsse.Signature{{KeyID: "de02e496aa"}, {KeyID: "de02e496aa"}}}
	r := uploadTrustReport(rejected(), env, "https://judge.example/")
	if r == nil || r.State != options.UploadTrustRejected {
		t.Fatalf("report = %+v", r)
	}
	if len(r.Add) != 1 || r.Add[0] != "the public key with key id de02e496aa" {
		t.Fatalf("add = %q, want the key id once", r.Add)
	}
	if r.Where != "https://judge.example/settings/api-tokens?tab=trust-sources" {
		t.Fatalf("where = %q", r.Where)
	}
}

func TestUploadTrustReport_CertificateNamesTheCAAtTheTopOfTheChain(t *testing.T) {
	root := issueCert(t, "court-root", nil, true)
	mid := issueCert(t, "court-issuing", root, true)
	leaf := issueCert(t, "court-build", mid, false)

	// The intermediate the envelope carries is issued by the root: name the root.
	env := dsse.Envelope{Signatures: []dsse.Signature{{KeyID: "x", Certificate: leaf.pem, Intermediates: [][]byte{mid.pem}}}}
	r := uploadTrustReport(rejected(), env, "")
	if r == nil || len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-root"` {
		t.Fatalf("report = %+v, want the root's subject", r)
	}
	if r.Where != "" {
		t.Fatalf("no platform URL, yet where = %q", r.Where)
	}

	// A leaf alone names its issuer.
	env = dsse.Envelope{Signatures: []dsse.Signature{{Certificate: leaf.pem}}}
	if r := uploadTrustReport(rejected(), env, ""); len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-issuing"` {
		t.Fatalf("leaf only: add = %q", r.Add)
	}

	// A chain that carries its self-signed root names that root.
	env = dsse.Envelope{Signatures: []dsse.Signature{{Certificate: leaf.pem, Intermediates: [][]byte{root.pem, mid.pem}}}}
	if r := uploadTrustReport(rejected(), env, ""); len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-root"` {
		t.Fatalf("root carried: add = %q", r.Add)
	}

	// An unrelated root in the bundle is not on the leaf's path.
	other := issueCert(t, "someone-elses-root", nil, true)
	env = dsse.Envelope{Signatures: []dsse.Signature{{Certificate: leaf.pem, Intermediates: [][]byte{other.pem, mid.pem}}}}
	if r := uploadTrustReport(rejected(), env, ""); len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-root"` {
		t.Fatalf("unrelated root in the bundle: add = %q, want the leaf's own chain", r.Add)
	}
}

// During a CA rotation two intermediates can share a subject but differ in key
// and issuer (#25167). The chain follows the one whose key signed the
// certificate below it, whatever order the bundle carries them in, and never
// one that only matches by name.
func TestUploadTrustReport_FollowsTheIssuerThatSignedNotTheName(t *testing.T) {
	oldRoot := issueCert(t, "court-root-2025", nil, true)
	newRoot := issueCert(t, "court-root-2026", nil, true)
	oldMid := issueCert(t, "court-issuing", oldRoot, true)
	newMid := issueCert(t, "court-issuing", newRoot, true)
	leaf := issueCert(t, "court-build", newMid, false)

	for name, bundle := range map[string][][]byte{
		"old first":      {oldMid.pem, newMid.pem},
		"new first":      {newMid.pem, oldMid.pem},
		"roots carried":  {oldMid.pem, oldRoot.pem, newMid.pem, newRoot.pem},
		"old root first": {oldRoot.pem, oldMid.pem, newRoot.pem, newMid.pem},
	} {
		env := dsse.Envelope{Signatures: []dsse.Signature{{Certificate: leaf.pem, Intermediates: bundle}}}
		if r := uploadTrustReport(rejected(), env, ""); r == nil || len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-root-2026"` {
			t.Errorf("%s: report = %+v, want the root that issued the leaf's own intermediate", name, r)
		}
	}

	// Only the namesake that did not sign the leaf is carried: the chain stops
	// at the leaf and names its issuer, never the namesake's root.
	env := dsse.Envelope{Signatures: []dsse.Signature{{Certificate: leaf.pem, Intermediates: [][]byte{oldMid.pem, oldRoot.pem}}}}
	if r := uploadTrustReport(rejected(), env, ""); r == nil || len(r.Add) != 1 || r.Add[0] != `the CA "CN=court-issuing"` {
		t.Errorf("namesake only: report = %+v, want the leaf's issuer", r)
	}
}

func TestUploadTrustReport_ReadsOnlyWhatItKnows(t *testing.T) {
	env := dsse.Envelope{Signatures: []dsse.Signature{{KeyID: "k\x1b[31m"}}}
	if r := uploadTrustReport(rejected(), env, ""); len(r.Add) != 0 {
		t.Fatalf("a key id carrying control bytes was echoed: %q", r.Add)
	}
	for _, tr := range []*archivista.UploadTrust{
		nil,
		{Version: 2, State: archivista.UploadTrustRejected},
		{Version: archivista.UploadTrustVersion, State: "MAYBE"},
	} {
		if r := uploadTrustReport(tr, env, ""); r != nil {
			t.Errorf("answer %+v read as %+v, want nothing", tr, r)
		}
	}
	for _, state := range []string{archivista.UploadTrustVerified, archivista.UploadTrustUnknown} {
		r := uploadTrustReport(&archivista.UploadTrust{Version: archivista.UploadTrustVersion, State: state}, env, "https://p")
		if r == nil || r.State != state || len(r.Add) != 0 || r.Where != "" {
			t.Errorf("%s read as %+v, want the state alone", state, r)
		}
	}
}

// checkedStore can ask; it records whether it was asked.
type checkedStore struct {
	asked, plain int
	trust        *archivista.UploadTrust
}

func (c *checkedStore) Store(context.Context, dsse.Envelope) (string, error) {
	c.plain++
	return "g", nil
}

func (c *checkedStore) StoreChecked(context.Context, dsse.Envelope) (string, *archivista.UploadTrust, error) {
	c.asked++
	return "g", c.trust, nil
}

func TestStoreEvidence_AsksOnlyWhenTheCallerWantsTheAnswer(t *testing.T) {
	c := &checkedStore{trust: rejected()}
	if _, err := storeEvidence(context.Background(), c, dsse.Envelope{}, evidenceRef{Step: "s"}); err != nil {
		t.Fatal(err)
	}
	if c.asked != 0 || c.plain != 1 {
		t.Fatalf("asked=%d plain=%d, want a plain store when no answer is wanted", c.asked, c.plain)
	}

	var got *archivista.UploadTrust
	if _, err := storeEvidence(context.Background(), c, dsse.Envelope{}, evidenceRef{Step: "s", trust: &got}); err != nil {
		t.Fatal(err)
	}
	if c.asked != 1 || got == nil || got.State != archivista.UploadTrustRejected {
		t.Fatalf("asked=%d got=%+v, want the answer delivered", c.asked, got)
	}

	// A target that cannot ask still stores, and the answer stays nil.
	got = rejected()
	if _, err := storeEvidence(context.Background(), &stubStore{gitoid: "g"}, dsse.Envelope{}, evidenceRef{Step: "s", trust: &got}); err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("a target that cannot ask left an answer behind: %+v", got)
	}
}

func TestWriteRunReport_PrintsTheTrustWarningUnlessSilenced(t *testing.T) {
	s := &options.RunSummary{Step: "build", Uploaded: true, Gitoid: "g", Trust: &options.UploadTrust{
		State: options.UploadTrustRejected, Add: []string{"the public key with key id ab"},
	}}
	for _, mode := range []options.SummaryMode{options.SummaryShort, options.SummaryFull} {
		var b bytes.Buffer
		writeRunReport(&b, mode, s, false, "")
		if !strings.Contains(b.String(), "the public key with key id ab") {
			t.Errorf("mode %v printed no trust warning:\n%s", mode, b.String())
		}
	}
	var b bytes.Buffer
	writeRunReport(&b, options.SummaryNone, s, false, "")
	if strings.Contains(b.String(), "trust") {
		t.Errorf("--summary none printed the trust warning: %q", b.String())
	}
}

// Driven through persistRunResults with a detached inventory beside the
// collection (#25167): only the collection upload asks the trust check, and
// the collection's answer, never an inventory's, reaches the run summary.
func TestPersistRunResults_AsksTrustOnTheCollectionUploadOnly(t *testing.T) {
	for _, collectionAnswer := range []string{archivista.UploadTrustRejected, archivista.UploadTrustVerified} {
		t.Run(collectionAnswer, func(t *testing.T) {
			inventoryProfile(t, "compact", "131072")
			ro, signer, _ := inventoryRunFixture(t)
			ro.UploadInventories = true
			mat := material.New(material.WithCompactInventory(true))
			results, err := workflow.RunWithExports("probe", workflow.RunWithSigners(signer), workflow.RunWithAttestors([]attestation.Attestor{mat}), workflow.RunWithAttestationOpts(attestation.WithWorkingDir(ro.WorkingDir)))
			if err != nil {
				t.Fatal(err)
			}
			summary := buildRunSummary(ro, nil, []attestation.Attestor{mat}, results, nil, "", nil)

			asked := map[string][]string{} // predicate type -> trust header per upload
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var env dsse.Envelope
				var st intoto.Statement
				if err := json.NewDecoder(r.Body).Decode(&env); err != nil || json.Unmarshal(env.Payload, &st) != nil {
					t.Error("upload is not a signed statement")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				asked[st.PredicateType] = append(asked[st.PredicateType], r.Header.Get(archivista.UploadTrustHeader))
				// The platform may answer on any upload; an inventory's
				// answer must never reach the summary.
				state := archivista.UploadTrustRejected
				if st.PredicateType == attestation.CollectionType {
					state = collectionAnswer
				}
				_, _ = w.Write([]byte(`{"gitoid":"stored","trust":{"version":1,"state":"` + state + `"}}`))
			}))
			defer srv.Close()
			ro.ArchivistaOptions = options.ArchivistaOptions{Enable: true, Url: srv.URL}

			if err := persistRunResults(t.Context(), &ro, results, summary, true); err != nil {
				t.Fatal(err)
			}
			if got := asked[fileinventory.Type]; len(got) != 1 || got[0] != "" {
				t.Errorf("inventory uploads sent trust headers %q, want one upload that does not ask", got)
			}
			if got := asked[attestation.CollectionType]; len(got) != 1 || got[0] != archivista.UploadTrustHeaderV1 {
				t.Errorf("collection uploads sent trust headers %q, want one that asks %q", got, archivista.UploadTrustHeaderV1)
			}
			if summary.Trust == nil || summary.Trust.State != collectionAnswer {
				t.Fatalf("summary trust = %+v, want the collection's answer %s", summary.Trust, collectionAnswer)
			}
			if collectionAnswer == archivista.UploadTrustRejected {
				keyID, err := signer.KeyID()
				if err != nil {
					t.Fatal(err)
				}
				if want := "the public key with key id " + keyID; len(summary.Trust.Add) != 1 || summary.Trust.Add[0] != want {
					t.Errorf("summary trust add = %q, want %q", summary.Trust.Add, want)
				}
			}
		})
	}
}
