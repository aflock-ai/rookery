package options

import (
	"fmt"
	"strings"
)

// UploadTrust is the platform's upload trust check for a run's stored
// collection (#25156, docs/design/planned/upload-trust-check.md in
// testifysec/judge): whether the tenant the envelope is stored in verifies its
// signer. State comes from the platform; Add and Where are cilock's own, built
// from the envelope it signed, never from anything the platform returned.
type UploadTrust struct {
	State string `json:"state"`
	// Add names what a tenant admin would add as a trust source: a CA by its
	// subject, or a public key by its key id. Set only for REJECTED.
	Add []string `json:"add,omitempty"`
	// Where is the platform page that adds a trust source.
	Where string `json:"where,omitempty"`
}

// The states the platform answers.
const (
	UploadTrustVerified = "VERIFIED"
	UploadTrustRejected = "REJECTED"
	UploadTrustUnknown  = "UNKNOWN"
)

// TrustWarning is what the run report prints about the trust check: a warning
// for REJECTED, a note for UNKNOWN, nothing otherwise. It never promises the
// envelope will verify: a rejection may be the signature's or the
// certificate's own fault, which no trust source repairs.
func (s *RunSummary) TrustWarning() string {
	if s == nil || s.Trust == nil {
		return ""
	}
	switch s.Trust.State {
	case UploadTrustRejected:
		var b strings.Builder
		b.WriteString("warning: the platform stored this envelope, but your tenant's trust pool, as it is now, does not verify its signer. The run and its upload are unaffected.\n")
		what := "the key or CA that signed it"
		if len(s.Trust.Add) > 0 {
			parts := make([]string, len(s.Trust.Add))
			for i, a := range s.Trust.Add {
				parts[i] = sanitizeForTerminal(a)
			}
			what = strings.Join(parts, " and ")
		}
		fmt.Fprintf(&b, "  a tenant admin can add %s as a trust source", what)
		if s.Trust.Where != "" {
			fmt.Fprintf(&b, " at %s", sanitizeForTerminal(s.Trust.Where))
		}
		b.WriteString(" (GraphQL createTrustSource, kind GENERIC_PEM)\n")
		b.WriteString("  if it is a trust source already, read the envelope's verification reason on the platform: the signature or the certificate's validity at signing may be at fault\n")
		return b.String()
	case UploadTrustUnknown:
		return "note: the platform could not check this envelope's signer against your tenant's trust pool just now\n"
	}
	return ""
}
