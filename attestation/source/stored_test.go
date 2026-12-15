// jade:ring local

package source

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
)

// subjectSHA is a well-formed sha256, so MemorySource indexes it.
var subjectSHA = strings.Repeat("a", 64)

// storedBytesOf renders a collection envelope the way a server may have
// stored it: indented, so a re-marshal of the decoded envelope names other
// bytes (#25757).
func storedBytesOf(t *testing.T, collectionName string) []byte {
	t.Helper()
	env := memoEnvelope(t, collectionName, map[string]string{"sha256": subjectSHA})
	compact, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, compact, "", "  "); err != nil {
		t.Fatal(err)
	}
	return indented.Bytes()
}

// TestArchivistaSourceRecordsTheStoredBytes: a countersign record binds the
// exact stored bytes, so the source records their gitoid and SHA-384 at
// download, not a digest of the decoded envelope.
func TestArchivistaSourceRecordsTheStoredBytes(t *testing.T) {
	raw := storedBytesOf(t, "step1")
	gid := envelopeGitoid(t, raw)
	var calls int32
	srv := memoServer(t, map[string][]byte{gid: raw}, &calls)
	defer srv.Close()

	got, err := NewArchivistaSource(archivista.New(srv.URL)).Search(context.Background(), "step1", []string{subjectSHA}, nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("search: %d envelopes, %v", len(got), err)
	}
	want := evidenceseal.StoredOf(raw)
	if got[0].Stored == nil || *got[0].Stored != want {
		t.Fatalf("Stored %+v, want the digests of the served bytes", got[0].Stored)
	}
	if want.Gitoid.String() != gid {
		t.Fatal("the recorded gitoid is not the one the source downloaded")
	}
	remarshal, _ := json.Marshal(got[0].Envelope)
	if evidenceseal.StoredOf(remarshal) == want {
		t.Fatal("precondition: the fixture must not survive a re-marshal")
	}
}

// TestPredicateSearchRecordsTheStoredBytes: an external attestation's signer
// is decided past a cutoff on the same record, so a predicate search records
// the served bytes too (#25825), from Archivista and from LoadBytes alike.
func TestPredicateSearchRecordsTheStoredBytes(t *testing.T) {
	raw := storedBytesOf(t, "step1")
	gid := envelopeGitoid(t, raw)
	var calls int32
	srv := memoServer(t, map[string][]byte{gid: raw}, &calls)
	defer srv.Close()
	got, err := NewArchivistaSource(archivista.New(srv.URL)).SearchByPredicateType(context.Background(), []string{attestation.CollectionType}, []string{subjectSHA})
	if err != nil || len(got) != 1 {
		t.Fatalf("search: %d envelopes, %v", len(got), err)
	}
	want := evidenceseal.StoredOf(raw)
	if got[0].Stored == nil || *got[0].Stored != want {
		t.Fatalf("archivista: Stored %+v, want the digests of the served bytes", got[0].Stored)
	}

	ms := NewMemorySource()
	if err := ms.LoadBytes("from-bytes", raw); err != nil {
		t.Fatal(err)
	}
	got, err = ms.SearchByPredicateType(context.Background(), []string{attestation.CollectionType}, []string{subjectSHA})
	if err != nil || len(got) != 1 {
		t.Fatalf("memory search: %d envelopes, %v", len(got), err)
	}
	if got[0].Stored == nil || *got[0].Stored != want {
		t.Fatalf("memory: Stored %+v, want the digests of the loaded bytes", got[0].Stored)
	}
}

// TestVerifiedSourceKeepsStored: the verified result is re-decoded from the
// signed payload, and the stored-bytes record the source made must survive
// that, or no countersign record could ever be checked against it.
func TestVerifiedSourceKeepsStored(t *testing.T) {
	signed, verifier := signedCollectionForSubject(t, "stored-ref", "step1", "sha256", attestedDigest)
	ce, err := EnvelopeToCollectionEnvelope("stored-ref", signed.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	stored := evidenceseal.StoredOf([]byte("the bytes the source read"))
	ce.Stored = &stored
	vs := NewVerifiedSource(&lyingSourcer{env: ce}, dsse.VerifyWithVerifiers(verifier))
	results, err := vs.Search(context.Background(), "step1", []string{attestedDigest}, nil)
	if err != nil || len(results) != 1 || len(results[0].Verifiers) == 0 {
		t.Fatalf("control: the candidate must verify: %v %+v", err, results)
	}
	if results[0].Stored == nil || *results[0].Stored != stored {
		t.Fatalf("Stored %+v after verification, want %+v", results[0].Stored, stored)
	}
}

// TestMemorySourceRecordsTheStoredBytes: LoadBytes holds the bytes and
// records them; LoadEnvelope never saw them and records nothing.
func TestMemorySourceRecordsTheStoredBytes(t *testing.T) {
	raw := storedBytesOf(t, "step1")
	ms := NewMemorySource()
	if err := ms.LoadBytes("from-bytes", raw); err != nil {
		t.Fatal(err)
	}
	decoded := memoEnvelope(t, "step1", map[string]string{"sha256": subjectSHA})
	if err := ms.LoadEnvelope("from-envelope", decoded); err != nil {
		t.Fatal(err)
	}
	got, err := ms.Search(context.Background(), "step1", []string{subjectSHA}, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("search: %d envelopes, %v", len(got), err)
	}
	for _, ce := range got {
		switch ce.Reference {
		case "from-bytes":
			if ce.Stored == nil || *ce.Stored != evidenceseal.StoredOf(raw) {
				t.Errorf("LoadBytes recorded %+v", ce.Stored)
			}
		case "from-envelope":
			if ce.Stored != nil {
				t.Errorf("LoadEnvelope recorded %+v for bytes it never held", ce.Stored)
			}
		default:
			t.Errorf("unexpected reference %q", ce.Reference)
		}
	}
}
