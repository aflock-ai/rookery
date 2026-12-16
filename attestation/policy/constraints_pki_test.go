// jade:ring local

package policy

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// EDIPI and subject pins read from a leaf whose chain ended at a root the
// functionary names (docs/design/planned/cilock-piv-pki-roots.md §4.3).

// pkiSAN encodes a subjectAltName holding each UPN as an otherName and one
// email, the shape of a DoD signature certificate.
func pkiSAN(t *testing.T, upns ...string) pkix.Extension {
	t.Helper()
	values := make([][]byte, 0, len(upns))
	for _, upn := range upns {
		value, err := asn1.MarshalWithParams(upn, "utf8")
		require.NoError(t, err)
		values = append(values, value)
	}
	return pkiSANValues(t, values...)
}

// pkiSANValues is pkiSAN over each UPN otherName's raw value DER.
func pkiSANValues(t *testing.T, values ...[]byte) pkix.Extension {
	t.Helper()
	contents := make([][]byte, 0, len(values))
	for _, value := range values {
		explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value})
		require.NoError(t, err)
		typeID, err := asn1.Marshal(oidUPN)
		require.NoError(t, err)
		contents = append(contents, append(typeID, explicit...))
	}
	return pkiSANOtherNames(t, contents...)
}

// pkiSANOtherNames is a subjectAltName of otherNames with the given contents
// and one email.
func pkiSANOtherNames(t *testing.T, contents ...[]byte) pkix.Extension {
	t.Helper()
	var names []byte
	for _, c := range contents {
		on, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: c})
		require.NoError(t, err)
		names = append(names, on...)
	}
	email, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("jane.doe@mail.mil")})
	require.NoError(t, err)
	seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(names, email...)})
	require.NoError(t, err)
	return pkix.Extension{Id: oidSubjectAltName, Value: seq}
}

// dodLeaf is a DoD-shaped signature certificate: CN LAST.FIRST.MIDDLE.EDIPI,
// emailProtection, and a SAN holding the UPNs and an email.
func dodLeaf(t *testing.T, issuer pkiCert, cn string, upns ...string) pkiCert {
	return pkiLeaf(t, issuer, cn, pkiSAN(t, upns...))
}

// rawSubjectLeaf is a signature leaf whose subject is the given RDNs, in
// encoding order, each a single attribute of a string type.
func rawSubjectLeaf(t *testing.T, issuer pkiCert, rdns ...pkix.AttributeTypeAndValue) pkiCert {
	t.Helper()
	seq := make(pkix.RDNSequence, 0, len(rdns))
	for _, a := range rdns {
		seq = append(seq, pkix.RelativeDistinguishedNameSET{a})
	}
	raw, err := asn1.Marshal(seq)
	require.NoError(t, err)
	return pkiIssue(t, &x509.Certificate{
		RawSubject:      raw,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		ExtraExtensions: []pkix.Extension{pkiSAN(t)},
	}, &issuer)
}

var (
	oidDC = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidCN = asn1.ObjectIdentifier{2, 5, 4, 3}
)

func ia5(s string) asn1.RawValue { return asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(s)} }

func utf8String(s string) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(s)}
}

func bmp(s string) asn1.RawValue {
	b := make([]byte, 0, 2*len(s))
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return asn1.RawValue{Tag: asn1.TagBMPString, Bytes: b}
}

// upnOtherNameWithTrailer is a UPN otherName's contents with a NULL after
// the explicit value, which a lenient struct decode would ignore.
func upnOtherNameWithTrailer(t *testing.T, upn string) []byte {
	t.Helper()
	explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustUTF8(t, upn)})
	require.NoError(t, err)
	typeID, err := asn1.Marshal(oidUPN)
	require.NoError(t, err)
	return append(append(typeID, explicit...), 0x05, 0x00)
}

// sanWithPrimitiveOtherName is a subjectAltName whose first GeneralName is a
// primitive [0], then an email.
func sanWithPrimitiveOtherName(t *testing.T) pkix.Extension {
	t.Helper()
	bad, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: []byte("1234567890@mil")})
	require.NoError(t, err)
	email, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("jane.doe@mail.mil")})
	require.NoError(t, err)
	seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(bad, email...)})
	require.NoError(t, err)
	return pkix.Extension{Id: oidSubjectAltName, Value: seq}
}

func mustIA5(t *testing.T, s string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(s, "ia5")
	require.NoError(t, err)
	return b
}

func mustUTF8(t *testing.T, s string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(s, "utf8")
	require.NoError(t, err)
	return b
}

func TestPKIIdentifierConstraints(t *testing.T) {
	f := newPKIFixture(t)
	otherInter := pkiCA(t, "Unrelated CA", &f.other)
	base := func(roots []string) CertConstraint {
		return CertConstraint{CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"}, URIs: []string{"*"}, Roots: roots}
	}
	cases := []struct {
		name   string
		leaf   pkiCert
		inter  pkiCert
		cc     func(CertConstraint) CertConstraint
		accept bool
	}{
		{"edipi from CN and UPN", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890", "1234567890@mil"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, true},
		{"edipi from UPN only", dodLeaf(t, f.inter, "Jane Doe", "1234567890@MIL"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, true},
		{"non-mil UPN is not an edipi source", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890", "9999999999@example.com"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, true},
		{"another person's edipi", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567891"}; return c }, false},
		{"CN and UPN disagree", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890", "1234567891@mil"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890", "1234567891"}; return c }, false},
		{"nine digits", dodLeaf(t, f.inter, "DOE.JANE.Q.123456789"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"*"}; return c }, false},
		{"eleven digits", dodLeaf(t, f.inter, "DOE.JANE.Q.12345678901"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"*"}; return c }, false},
		{"no dot", dodLeaf(t, f.inter, "1234567890"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"*"}; return c }, false},
		{"trailing space", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890 "), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"*"}; return c }, false},
		{"any edipi, leaf has one", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890"), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"*"}; return c }, true},
		{"edipi with roots *", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890"), f.inter,
			func(c CertConstraint) CertConstraint {
				c.Roots = []string{"*"}
				c.EDIPIs = []string{"1234567890"}
				return c
			}, false},
		{"same CN from an unnamed policy root", dodLeaf(t, otherInter, "DOE.JANE.Q.1234567890"), otherInter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		{"subject exact", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890"), f.inter,
			func(c CertConstraint) CertConstraint {
				c.Subjects = []string{"CN=DOE.JANE.Q.1234567890,O=U.S. Government,C=US"}
				return c
			}, true},
		{"subject differs", dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890"), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{"CN=DOE.JANE.Q.1234567890"}; return c }, false},
		{"subject with IA5 domain components, as RFC 4514 spells them",
			rawSubjectLeaf(t, f.inter, pkix.AttributeTypeAndValue{Type: oidDC, Value: ia5("com")},
				pkix.AttributeTypeAndValue{Type: oidDC, Value: ia5("example")}, pkix.AttributeTypeAndValue{Type: oidCN, Value: "Jane"}), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{"CN=Jane,DC=example,DC=com"}; return c }, true},
		{"subject value escaped",
			rawSubjectLeaf(t, f.inter, pkix.AttributeTypeAndValue{Type: oidCN, Value: "Doe, Jane"}), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{`CN=Doe\, Jane`}; return c }, true},
		{"a comma in a value is not an RDN boundary",
			rawSubjectLeaf(t, f.inter, pkix.AttributeTypeAndValue{Type: oidCN, Value: "Doe, Jane"}), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{"CN=Doe, Jane"}; return c }, false},
		{"UPN with trailing DER is no EDIPI source",
			pkiLeaf(t, f.inter, "Jane Doe", pkiSANValues(t, append(mustUTF8(t, "1234567890@mil"), 0x05, 0x00))), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		{"otherName with a field after its value is no EDIPI source",
			pkiLeaf(t, f.inter, "Jane Doe", pkiSANOtherNames(t, upnOtherNameWithTrailer(t, "1234567890@mil"))), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		{"a UPN that is not a UTF8String is no EDIPI source",
			pkiLeaf(t, f.inter, "Jane Doe", pkiSANValues(t, mustIA5(t, "1234567890@mil"))), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		{"BMPString CN matches as text", rawSubjectLeaf(t, f.inter, pkix.AttributeTypeAndValue{Type: oidCN, Value: bmp("Jane")}), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{"CN=Jane"}; return c }, true},
		{"UTF8String CN matches as the same text", rawSubjectLeaf(t, f.inter, pkix.AttributeTypeAndValue{Type: oidCN, Value: utf8String("Jane")}), f.inter,
			func(c CertConstraint) CertConstraint { c.Subjects = []string{"CN=Jane"}; return c }, true},
		// Go's Subject.CommonName is the last CN; every CN counts.
		{"two CNs with different EDIPIs, pin the last", rawSubjectLeaf(t, f.inter,
			pkix.AttributeTypeAndValue{Type: oidCN, Value: "DOE.JANE.Q.1234567890"}, pkix.AttributeTypeAndValue{Type: oidCN, Value: "ROE.RICH.1234567891"}), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567891"}; return c }, false},
		{"two CNs with different EDIPIs, pin the first", rawSubjectLeaf(t, f.inter,
			pkix.AttributeTypeAndValue{Type: oidCN, Value: "DOE.JANE.Q.1234567890"}, pkix.AttributeTypeAndValue{Type: oidCN, Value: "ROE.RICH.1234567891"}), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		{"two CNs with the same EDIPI", rawSubjectLeaf(t, f.inter,
			pkix.AttributeTypeAndValue{Type: oidCN, Value: "DOE.JANE.Q.1234567890"}, pkix.AttributeTypeAndValue{Type: oidCN, Value: "DOE.J.1234567890"}), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, true},
		{"a CN that is not a string yields no EDIPI", rawSubjectLeaf(t, f.inter,
			pkix.AttributeTypeAndValue{Type: oidCN, Value: "DOE.JANE.Q.1234567890"}, pkix.AttributeTypeAndValue{Type: oidCN, Value: 1234567890}), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
		// A primitive [0] is a malformed otherName, not some other name: the
		// SAN is unreadable, so even a matching CN yields no EDIPI.
		{"primitive [0] in the SAN, matching CN", pkiLeaf(t, f.inter, "DOE.JANE.Q.1234567890", sanWithPrimitiveOtherName(t)), f.inter,
			func(c CertConstraint) CertConstraint { c.EDIPIs = []string{"1234567890"}; return c }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := cryptoutil.NewX509Verifier(c.leaf.cert, []*x509.Certificate{c.inter.cert, f.inter.cert},
				[]*x509.Certificate{f.root.cert, f.other.cert}, time.Now(),
				cryptoutil.WithLeafExtKeyUsages(f.root.cert, f.bundles["pki"].LeafExtKeyUsages...),
				cryptoutil.WithLeafExtKeyUsages(f.other.cert, f.bundles["pki"].LeafExtKeyUsages...))
			require.NoError(t, err)
			err = c.cc(base([]string{"pki"})).Check(v, f.bundles)
			if c.accept {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
