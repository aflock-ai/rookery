// Copyright 2026 TestifySec, Inc.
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

package designsignoff

import (
	"bytes"
	"html"
	"regexp"
	"strings"

	ds "github.com/aflock-ai/rookery/attestation/designsignoff"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// markdown is goldmark with its CommonMark defaults, the parser jade's sign
// page renders the document with (jade/cmd/design_signoff_sign.go), so a
// heading or a list is one here exactly when the signer sees one.
var markdown = goldmark.New()

var (
	decisionHeadings = map[string]bool{"Open decisions": true, "Decisions for Cole": true, "Decisions needed from Cole": true}
	decisionLead     = regexp.MustCompile(`^D-([1-9][0-9]*)(?:[^0-9]|$)`)
)

// DecisionIDs returns the D-<n> ids a document declares, in document order,
// by walking its goldmark AST: the section is a top-level H2 (ATX or setext,
// at any indent CommonMark allows) whose visible text is exactly "Open decisions",
// "Decisions for Cole" or "Decisions needed from Cole", up to the next
// top-level H1 or H2; each item of a top-level list in it whose text begins
// with D-<n>, optionally bold, declares one id. Code blocks, HTML blocks and
// comments, and anything inside a block quote or a list item are never
// decisions or headings. Two such headings, a heading with no ids, or a
// repeated id is refused (DSO-28a/b/c). No heading means no decisions.
//
// A line scanner kept fence state by hand, and each of a nested fence, an
// indented or setext heading and an HTML comment holding ``` hid a visible
// decisions section from it (Codex, #16681). jade's copy walks the same AST;
// both run jade/cmd/testdata/design_signoff_answers_cases.json.
func DecisionIDs(content string) ([]string, error) {
	src := []byte(content)
	doc := markdown.Parser().Parse(text.NewReader(src))
	var ids []string
	seen := map[string]bool{}
	headings, inSection := 0, false
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		if h, ok := n.(*ast.Heading); ok && h.Level <= 2 {
			inSection = h.Level == 2 && decisionHeadings[visibleText(h, src)]
			if inSection {
				headings++
			}
			continue
		}
		if list, ok := n.(*ast.List); ok && inSection {
			var err error
			if ids, err = listIDs(list, src, ids, seen); err != nil {
				return nil, err
			}
		}
	}
	switch {
	case headings > 1:
		return nil, ds.Refuse(ds.CodeDecisionsAmbiguous, "the document has %d decisions headings; it must have at most one", headings)
	case headings == 1 && len(ids) == 0:
		return nil, ds.Refuse(ds.CodeDecisionsUnmarked, "the decisions section marks no decision with D-<n>; mark each one so it can be answered")
	}
	return ids, nil
}

// listIDs appends the ids a top-level list's items declare, refusing a
// repeat.
func listIDs(list *ast.List, src []byte, ids []string, seen map[string]bool) ([]string, error) {
	for item := list.FirstChild(); item != nil; item = item.NextSibling() {
		id := itemID(item, src)
		if id == "" {
			continue
		}
		if seen[id] {
			return nil, ds.Refuse(ds.CodeDuplicateDecisionID, "decision %s is declared twice", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

// itemID is the D-<n> a list item declares, or "": the visible text of its
// first block begins with D-<n>, however it is marked up.
func itemID(item ast.Node, src []byte) string {
	block := item.FirstChild()
	if block == nil || (block.Kind() != ast.KindParagraph && block.Kind() != ast.KindTextBlock) {
		return ""
	}
	if m := decisionLead.FindStringSubmatch(visibleText(block, src)); m != nil {
		return "D-" + m[1]
	}
	return ""
}

// visibleText is the text the page shows for n: n rendered by the page's
// renderer, tags dropped, entities decoded (so &#32; and \- read as the
// signer sees them), and every run of Unicode space, NBSP included, one
// space. Text is compared as rendered, never as source.
func visibleText(n ast.Node, src []byte) string {
	var b bytes.Buffer
	if err := markdown.Renderer().Render(&b, src, n); err != nil {
		return ""
	}
	return strings.Join(strings.Fields(html.UnescapeString(tag.ReplaceAllString(b.String(), ""))), " ")
}

var tag = regexp.MustCompile(`<[^>]*>`)
