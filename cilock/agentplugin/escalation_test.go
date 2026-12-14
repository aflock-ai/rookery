// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package agentplugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// escalationRef is the reference that says when and how an agent asks a person.
const escalationRef = "references/escalation.md"

// The skill carries the escalation rules: SKILL.md states the one rule and
// links the reference, the description triggers on a person's decision,
// approval or review, and the reference names every tool and reason an agent
// needs to ask through the Pushgate MCP and nowhere else.
func TestSkillCarriesEscalationRules(t *testing.T) {
	fm, body := frontmatter(t, SkillMarkdown())
	desc, _ := fm["description"].(string)
	for _, w := range []string{"decision", "approval", "review"} {
		if !strings.Contains(desc, w) {
			t.Errorf("description does not mention %q, so the skill would not load when an agent needs a person's %s", w, w)
		}
	}
	rules := section(t, body, "## Rules you never break")
	if !strings.Contains(rules, "only through the Pushgate MCP") {
		t.Error("\"Rules you never break\" does not say to ask a person only through the Pushgate MCP")
	}
	need := section(t, body, "## When you need a person")
	if !strings.Contains(need, "]("+escalationRef+")") {
		t.Errorf("\"When you need a person\" does not link %s", escalationRef)
	}

	ref, err := ReadFile(escalationRef)
	if err != nil {
		t.Fatalf("%s is not in the skill: %v", escalationRef, err)
	}
	text := string(ref)
	for _, w := range []string{
		// The reason enum, every value.
		"`product_decision`", "`credential`", "`risky_action`", "`unnecessary_ask`", "`missing_context`",
		"`code_review`", "`design_signoff`", "`permission_denied`", "`physical_action`", "`spend`",
		// What the person is asked to do, every request type.
		"`approve`", "`choose`", "`grant`", "`sign_in`", "`do`",
		// What the agent does when a tool is missing.
		"not listed",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not name %s", escalationRef, w)
		}
	}
	// Every tool, hosted and through cilockd, is a row of the tools table.
	for _, tool := range []string{
		"pushgate_needs_person", "pushgate_request_person", "pushgate_request_human_review",
		"pushgate_human_review", "pushgate_needs_status",
	} {
		row := "| `" + tool + "` | `platform_" + tool + "` |"
		if !strings.Contains(text, row) {
			t.Errorf("%s has no tools row for %s and platform_%s", escalationRef, tool, tool)
		}
	}
	// The rules are bullets R0 to R7 under their own heading, in order, so
	// deleting one fails here even if its number is still cited elsewhere.
	rulesRef := section(t, "\n"+text, "## The rules, in order")
	at := 0
	for i := 0; i <= 7; i++ {
		bullet := fmt.Sprintf("\n- **R%d ", i)
		j := strings.Index(rulesRef[at:], bullet)
		if j < 0 {
			t.Errorf("%s: \"The rules, in order\" has no R%d bullet after R%d", escalationRef, i, i-1)
			continue
		}
		at += j + len(bullet)
	}
	waiting := oneLine(section(t, "\n"+text, "## Filing and waiting"))
	if !strings.Contains(waiting, "`status` is `open`, `signing`, `signed`, `expired`, `superseded` or `withdrawn`") {
		t.Errorf("%s: waiting instructions must give the sign-off item statuses", escalationRef)
	}
	// A person's word never stands in for the platform's answer to an
	// approve or grant ask; for choose, do and sign_in the agent may act on it.
	// An agent cannot tell a relayed "approved" from a claim in chat, so with
	// no read tool the subject waits for the tool, not for the item page.
	// Whitespace is collapsed so a rewrap of the prose does not fail the test.
	word := oneLine(section(t, "\n"+text, "### A person's word and the platform's answer"))
	for _, w := range []string{
		"never stands in for the platform's answer",
		"`approve`", "`grant`", "`risky_action`", "`spend`", "`code_review`", "`design_signoff`", "`permission_denied`",
		"Stay blocked on that subject until `pushgate_human_review` shows `status=signed` and `decision=approve`",
		"until the tool is listed and shows `status=signed` and `decision=approve`", "what the item page shows",
		"Keep working on other work", "tell your human once", "waiting on `pushgate_human_review`", "a missing or different `decision`",
		"`choose`", "`do`", "`sign_in`", "may act on the human's word", "leave the item",
	} {
		if !strings.Contains(word, w) {
			t.Errorf("%s: \"A person's word and the platform's answer\" does not say %q", escalationRef, w)
		}
	}
	missing := oneLine(section(t, "\n"+text, "## The tools"))
	if !strings.Contains(missing, "stays blocked until the tool is listed and shows `status=signed` and `decision=approve`") {
		t.Errorf("%s: \"If a tool is not listed\" does not say an approve or grant ask waits for pushgate_human_review", escalationRef)
	}
	for _, bad := range []string{"until the human opens the item page", "it shows the item approved"} {
		if strings.Contains(oneLine(text), bad) {
			t.Errorf("%s still lets the item page the human opens unblock an approve or grant ask (%q)", escalationRef, bad)
		}
	}
	if !strings.Contains(text, "## Never") {
		t.Errorf("%s has no Never list", escalationRef)
	}
}

// The plugin is public and generic: no file in it names a vendor's tenant,
// a person, or an email address a customer's agent should not act on.
func TestSkillIsTenantNeutral(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	banned := regexp.MustCompile(`(?i)testifysec|\bcole\b|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	for _, f := range files {
		if banned.Match(f.Data) {
			t.Errorf("%s names a vendor tenant, a person or an email address (pattern %s); the plugin is for any customer's agent", f.Path, banned)
		}
	}
	mcp, err := os.ReadFile(filepath.Join(PluginDir, ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if banned.Match(mcp) {
		t.Errorf(".mcp.json names a vendor tenant, a person or an email address (pattern %s)", banned)
	}
}

// The plugin's .mcp.json registers cilock's MCP server, so a marketplace
// install exposes the platform_pushgate_* tools without a manual `mcp add`.
// The name and command are the ones `cilock mcp config` prints
// (cli/mcp_config.go: mcpServerName "cilockd", argv `cilock mcp`), so a
// skill that says "cilockd" means the same server either way.
func TestPluginRegistersCilockMCPServer(t *testing.T) {
	// Decoded as plain maps so every key is seen: a key this test does not
	// expect (env, headers, url, ...) fails it, whatever its value. Failures
	// name keys only, never values, so a credential is not copied into a log.
	raw, err := os.ReadFile(filepath.Join(PluginDir, ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	// encoding/json keeps the last of two equal keys, so a duplicate could
	// hide a value the checks below never see. Refuse duplicates first.
	for _, dup := range duplicateKeys(t, raw) {
		t.Errorf(".mcp.json repeats the key %s", dup)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf(".mcp.json: %v", err)
	}
	onlyKeys(t, ".mcp.json", cfg, "mcpServers")
	servers, ok := cfg["mcpServers"].(map[string]any)
	if !ok {
		t.Fatal(".mcp.json: mcpServers is not an object")
	}
	onlyKeys(t, ".mcp.json mcpServers", servers, "cilockd")
	srv, ok := servers["cilockd"].(map[string]any)
	if !ok {
		t.Fatal(".mcp.json: mcpServers.cilockd is not an object")
	}
	// A plain stdio server: a command and its arguments, nothing that could
	// carry a credential or point at a remote.
	onlyKeys(t, ".mcp.json mcpServers.cilockd", srv, "command", "args")
	args, _ := srv["args"].([]any)
	if srv["command"] != "cilock" || len(args) != 1 || args[0] != "mcp" {
		t.Error(".mcp.json: mcpServers.cilockd must launch exactly `cilock mcp` (command \"cilock\", args [\"mcp\"])")
	}
	// .mcp.json is plugin wiring, not a skill file: `cilock skill install`
	// copies only the skill, so it must not be embedded.
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".mcp.json") {
			t.Errorf("the embedded skill carries %s; it belongs at the plugin root only", f.Path)
		}
	}
}

// section returns the body of one "## " heading up to the next one.
func section(t *testing.T, body, heading string) string {
	t.Helper()
	i := strings.Index(body, "\n"+heading+"\n")
	if i < 0 {
		t.Fatalf("no %q section", heading)
	}
	rest := body[i+len(heading)+2:]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// oneLine collapses every run of whitespace to one space.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// onlyKeys fails unless m has exactly the keys want. It names keys, never
// values.
func onlyKeys(t *testing.T, where string, m map[string]any, want ...string) {
	t.Helper()
	allowed := map[string]bool{}
	for _, k := range want {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			t.Errorf("%s has no %q key", where, k)
		}
	}
	for k := range m {
		if !allowed[k] {
			t.Errorf("%s has unexpected key %q; only %v are allowed", where, k, want)
		}
	}
}

// duplicateKeys walks a JSON document token by token and returns the path of
// every object key that appears twice in the same object, at any depth. It
// names paths only, never values.
func duplicateKeys(t *testing.T, data []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var dups []string
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := k.(string)
				p := path + "." + key
				if seen[key] {
					dups = append(dups, p)
				}
				seen[key] = true
				if err := walk(p); err != nil {
					return err
				}
			}
			_, err = dec.Token() // }
			return err
		case json.Delim('['):
			for i := 0; dec.More(); i++ {
				if err := walk(fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
			_, err = dec.Token() // ]
			return err
		}
		return nil
	}
	if err := walk("$"); err != nil {
		t.Fatalf("read JSON: %v", err)
	}
	return dups
}

func TestDuplicateKeysFindsRepeatsAtAnyDepth(t *testing.T) {
	cases := []struct {
		doc  string
		want []string
	}{
		{`{"a":1,"b":{"c":[1,{"d":2}]}}`, nil},
		{`{"a":1,"a":2}`, []string{"$.a"}},
		{`{"m":{"s":{"args":["x"],"args":["mcp"]}}}`, []string{"$.m.s.args"}},
		{`{"l":[{"k":1,"k":2}]}`, []string{"$.l[0].k"}},
	}
	for _, c := range cases {
		got := duplicateKeys(t, []byte(c.doc))
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("duplicateKeys(%s) = %v, want %v", c.doc, got, c.want)
		}
	}
}
