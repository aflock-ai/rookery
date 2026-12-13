package evidenceseal

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LeafPrefix starts every v1 leaf; the 32 raw gitoid bytes follow.
const LeafPrefix = "judge-evidence-seal/v1/gitoid-sha256\n"

// Gitoid is the sha256 git-blob id of an envelope's exact bytes, as stored
// in archivista_dsses.gitoid_sha256.
type Gitoid [32]byte

// GitoidOf computes the gitoid of envelope bytes: sha256("blob <len>\0" || b).
func GitoidOf(envelope []byte) Gitoid {
	h := sha256.New()
	h.Write([]byte("blob " + strconv.Itoa(len(envelope)) + "\x00"))
	h.Write(envelope)
	var g Gitoid
	copy(g[:], h.Sum(nil))
	return g
}

// ParseGitoid takes the 64 lowercase hex digits the database stores.
func ParseGitoid(s string) (Gitoid, error) {
	var g Gitoid
	if len(s) != 64 || strings.ToLower(s) != s {
		return g, fmt.Errorf("gitoid %q is not 64 lowercase hex digits", s)
	}
	if _, err := hex.Decode(g[:], []byte(s)); err != nil {
		return g, fmt.Errorf("gitoid %q: %w", s, err)
	}
	return g, nil
}

func (g Gitoid) String() string { return hex.EncodeToString(g[:]) }

func leafHash(g Gitoid) []byte { return hashLeaf(append([]byte(LeafPrefix), g[:]...)) }

// Tree is the sealed set: gitoids sorted by their bytes, duplicates removed.
type Tree struct {
	gitoids []Gitoid
	hashes  [][]byte
}

// NewTree sorts and de-duplicates gitoids so any order of the same set
// gives the same root.
func NewTree(gitoids []Gitoid) *Tree {
	gs := slices.Clone(gitoids)
	slices.SortFunc(gs, func(a, b Gitoid) int { return bytes.Compare(a[:], b[:]) })
	gs = slices.Compact(gs)
	hs := make([][]byte, len(gs))
	for i, g := range gs {
		hs[i] = leafHash(g)
	}
	return &Tree{gitoids: gs, hashes: hs}
}

func (t *Tree) Size() uint64      { return uint64(len(t.gitoids)) }
func (t *Tree) Root() []byte      { return treeRoot(t.hashes) }
func (t *Tree) Gitoids() []Gitoid { return t.gitoids }

// Proof shows one gitoid is a leaf of a sealed tree.
type Proof struct {
	Gitoid string   `json:"gitoid"`
	Index  uint64   `json:"index"`
	Path   []string `json:"path"`
}

// Prove returns the inclusion proof for g, or an error when g is not sealed.
func (t *Tree) Prove(g Gitoid) (Proof, error) {
	i, found := slices.BinarySearchFunc(t.gitoids, g, func(a, b Gitoid) int { return bytes.Compare(a[:], b[:]) })
	if !found {
		return Proof{}, fmt.Errorf("gitoid %s is not in this seal", g)
	}
	p := Proof{Gitoid: g.String(), Index: uint64(i), Path: []string{}} //nolint:gosec // i is an index BinarySearchFunc returned, never negative
	for _, h := range inclusionProof(t.hashes, i) {
		p.Path = append(p.Path, hex.EncodeToString(h))
	}
	return p, nil
}

// Checkpoint is the signed statement (docs/design/planned/evidence-seal.md §4).
type Checkpoint struct {
	Origin    string
	Size      uint64
	Root      []byte
	Cutoff    time.Time
	Sealed    time.Time
	KeySHA256 string
}

const (
	checkpointHeader = "judge-evidence-seal/v1"
	leafScheme       = "sha384-rfc6962/gitoid-sha256/v1"
)

// Marshal is the exact byte string that is signed.
func (c Checkpoint) Marshal() []byte {
	return []byte(strings.Join([]string{
		checkpointHeader,
		"origin " + c.Origin,
		"leaf " + leafScheme,
		"size " + strconv.FormatUint(c.Size, 10),
		"root " + hex.EncodeToString(c.Root),
		"cutoff " + c.Cutoff.UTC().Format(time.RFC3339),
		"sealed " + c.Sealed.UTC().Format(time.RFC3339),
		"key " + c.KeySHA256,
	}, "\n") + "\n")
}

// ParseCheckpoint accepts only the exact shape Marshal writes: it re-marshals
// what it parsed and refuses any difference.
func ParseCheckpoint(b []byte) (Checkpoint, error) {
	var c Checkpoint
	names := []string{"origin", "leaf", "size", "root", "cutoff", "sealed", "key"}
	lines := strings.Split(string(b), "\n")
	if len(lines) != len(names)+2 || lines[0] != checkpointHeader {
		return c, errors.New("checkpoint is not judge-evidence-seal/v1")
	}
	v := map[string]string{}
	for i, n := range names {
		val, ok := strings.CutPrefix(lines[i+1], n+" ")
		if !ok {
			return c, fmt.Errorf("checkpoint line %d is not %q", i+2, n)
		}
		v[n] = val
	}
	size, sizeErr := strconv.ParseUint(v["size"], 10, 64)
	root, rootErr := hex.DecodeString(v["root"])
	cutoff, cutoffErr := time.Parse(time.RFC3339, v["cutoff"])
	sealed, sealedErr := time.Parse(time.RFC3339, v["sealed"])
	key, keyErr := hex.DecodeString(v["key"])
	if err := errors.Join(sizeErr, rootErr, cutoffErr, sealedErr, keyErr); err != nil {
		return c, fmt.Errorf("checkpoint: %w", err)
	}
	if len(root) != 48 || len(key) != sha256.Size || v["origin"] == "" {
		return c, errors.New("checkpoint root, key or origin has the wrong shape")
	}
	c = Checkpoint{Origin: v["origin"], Size: size, Root: root, Cutoff: cutoff, Sealed: sealed, KeySHA256: hex.EncodeToString(key)}
	// Re-marshalling refuses every other spelling: the leaf scheme, a zone
	// other than Z, leading zeros, upper-case hex, a missing final newline.
	if !bytes.Equal(c.Marshal(), b) {
		return c, errors.New("checkpoint is not in canonical form")
	}
	return c, nil
}

// KeySHA256 is the hex SHA-256 of a DER SubjectPublicKeyInfo.
func KeySHA256(spki []byte) string {
	s := sha256.Sum256(spki)
	return hex.EncodeToString(s[:])
}

// Timestamp is one external RFC 3161 token over SHA-384 of the signature.
type Timestamp struct {
	TSA   string `json:"tsa"`
	URL   string `json:"url"`
	Token []byte `json:"token"`
}

// Bundle is the published seal.
type Bundle struct {
	Checkpoint string      `json:"checkpoint"`
	Signature  []byte      `json:"signature"`
	PublicKey  []byte      `json:"public_key"`
	KeyRef     string      `json:"key_ref"`
	Timestamps []Timestamp `json:"timestamps"`
}

// Verified is what a bundle proves once VerifyBundle accepts it.
type Verified struct {
	Checkpoint Checkpoint
	// TSATimes holds each pinned TSA's time for the signed root. The seal's
	// date is the latest of them, never the checkpoint's own sealed line.
	TSATimes map[string]time.Time
}

// VerifyBundle checks the bundle against the pinned key: the public key must
// hash to keySHA256 and be named by the checkpoint, the signature must verify
// under it, and there must be one valid token from every pinned TSA.
func VerifyBundle(b Bundle, keySHA256 string) (Verified, error) {
	var v Verified
	if keySHA256 == "" {
		return v, errors.New("a seal key pin is required")
	}
	if got := KeySHA256(b.PublicKey); got != keySHA256 {
		return v, fmt.Errorf("seal key %s is not the pinned key %s", got, keySHA256)
	}
	if _, err := x509.ParsePKIXPublicKey(b.PublicKey); err != nil {
		return v, err
	}
	cp, err := ParseCheckpoint([]byte(b.Checkpoint))
	if err != nil {
		return v, err
	}
	if cp.KeySHA256 != keySHA256 {
		return v, errors.New("checkpoint names a different key")
	}
	if err := VerifySignature(b.PublicKey, []byte(b.Checkpoint), b.Signature); err != nil {
		return v, err
	}
	v.Checkpoint, v.TSATimes = cp, map[string]time.Time{}
	for _, ts := range b.Timestamps {
		if _, dup := v.TSATimes[ts.TSA]; dup {
			return v, fmt.Errorf("two tokens from tsa %s", ts.TSA)
		}
		at, err := VerifyToken(ts.TSA, ts.Token, b.Signature)
		if err != nil {
			return v, err
		}
		v.TSATimes[ts.TSA] = at
	}
	for _, t := range TSAs {
		if _, ok := v.TSATimes[t.Name]; !ok {
			return v, fmt.Errorf("no token from pinned tsa %s", t.Name)
		}
	}
	return v, nil
}

// VerifyInclusion proves envelope (its exact bytes) is a leaf of the sealed
// tree. The size and root come from the verified checkpoint, never the proof.
func VerifyInclusion(envelope []byte, v Verified, p Proof) error {
	g := GitoidOf(envelope)
	if p.Gitoid != g.String() {
		return fmt.Errorf("proof is for gitoid %s, the envelope is %s", p.Gitoid, g)
	}
	path := make([][]byte, len(p.Path))
	for i, h := range p.Path {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 48 {
			return fmt.Errorf("proof path entry %d is not 48 bytes of hex", i)
		}
		path[i] = b
	}
	return verifyInclusion(leafHash(g), p.Index, v.Checkpoint.Size, path, v.Checkpoint.Root)
}
