// jade:ring local
// Copyright 2025 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package git

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/filesystem"
	"github.com/stretchr/testify/require"
)

// objectScanCounter counts every full scan of the object store. A scan reads
// every object of a type in every pack; on the judge repository (1.1M
// objects) that is 15 to 100 seconds per cilock run, six times per mint.
type objectScanCounter struct {
	*filesystem.Storage
	scans int
}

func (c *objectScanCounter) IterEncodedObjects(t plumbing.ObjectType) (storer.EncodedObjectIter, error) {
	c.scans++
	return c.Storage.IterEncodedObjects(t)
}

func tagSig() *object.Signature {
	return &object.Signature{Name: "T", Email: "t@example.com", When: time.Unix(1700000000, 0)}
}

func TestTagsPointingAtReadsRefsNotTheObjectStore(t *testing.T) {
	dir := t.TempDir()
	plain, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := plain.Worktree()
	require.NoError(t, err)
	first, err := wt.Commit("first", &git.CommitOptions{Author: tagSig(), AllowEmptyCommits: true})
	require.NoError(t, err)
	head, err := wt.Commit("second", &git.CommitOptions{Author: tagSig(), AllowEmptyCommits: true})
	require.NoError(t, err)

	// annotated tag on head, a lightweight tag on head, an annotated tag on
	// an older commit, and a tag of the head tag (a chain).
	inner, err := plain.CreateTag("v1", head, &git.CreateTagOptions{Tagger: tagSig(), Message: "on head"})
	require.NoError(t, err)
	_, err = plain.CreateTag("light", head, nil)
	require.NoError(t, err)
	_, err = plain.CreateTag("old", first, &git.CreateTagOptions{Tagger: tagSig(), Message: "on first"})
	require.NoError(t, err)
	_, err = plain.CreateTag("outer", inner.Hash(), &git.CreateTagOptions{Tagger: tagSig(), Message: "tag of v1"})
	require.NoError(t, err)

	counting := &objectScanCounter{Storage: filesystem.NewStorage(osfs.New(dir+"/.git"), cache.NewObjectLRUDefault())}
	repo, err := git.Open(counting, osfs.New(dir))
	require.NoError(t, err)

	got, err := tagsPointingAt(repo, head)
	require.NoError(t, err)

	names := make([]string, 0, len(got))
	for _, tg := range got {
		names = append(names, tg.Name)
	}
	require.Equal(t, []string{"v1"}, names, "only the tag object whose target is HEAD, once, however many refs reach it")
	require.Zero(t, counting.scans, "tags must come from refs/tags, not from a scan of every object in the repository")
}

// A chain longer than any fixed cap, reachable only through its outermost
// ref: the innermost tag (the one whose target is HEAD) must still be recorded.
func TestTagsPointingAtWalksALongChainFromItsOnlyRef(t *testing.T) {
	dir := t.TempDir()
	plain, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := plain.Worktree()
	require.NoError(t, err)
	head, err := wt.Commit("only", &git.CommitOptions{Author: tagSig(), AllowEmptyCommits: true})
	require.NoError(t, err)

	const depth = 40
	target := head
	names := make([]string, 0, depth)
	for i := 0; i < depth; i++ {
		name := fmt.Sprintf("t%02d", i)
		names = append(names, name)
		ref, err := plain.CreateTag(name, target, &git.CreateTagOptions{Tagger: tagSig(), Message: name})
		require.NoError(t, err)
		target = ref.Hash()
	}
	// Leave only the outermost ref; every inner tag object is reachable
	// solely through the chain.
	for _, name := range names[:depth-1] {
		require.NoError(t, plain.DeleteTag(name))
	}

	got, err := tagsPointingAt(plain, head)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "t00", got[0].Name, "the innermost tag object targets HEAD and must not be lost to a depth cap")
}
