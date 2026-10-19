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

// jade:ring local

package mcptools

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func caller(uid string) Caller {
	return Caller{OS: "linux", UID: uid, Username: "u" + uid, VerifiedBy: VerifiedBySockDiag, Cookie: "4242"}
}

func TestCallerFromRefusesEveryIncompleteIdentity(t *testing.T) {
	good := caller("1001")
	if _, ok := CallerFrom(WithCaller(context.Background(), good)); !ok {
		t.Fatal("a complete caller was refused")
	}
	win := Caller{OS: "windows", SID: "S-1-5-21-1-2-3-1001", Username: "u", VerifiedBy: VerifiedByGetExtendedTCPTable, Cookie: "7"}
	if _, ok := CallerFrom(WithCaller(context.Background(), win)); !ok {
		t.Fatal("a complete windows caller was refused")
	}
	// A uid with no account entry (a container run with --user 1234)
	// resolves no name. The name is display only; identity is the uid or
	// SID, the verification source and the cookie, so the caller is served.
	nameless := good
	nameless.Username = ""
	if got, ok := CallerFrom(WithCaller(context.Background(), nameless)); !ok || got.Key() != "uid:1001" || got.DisplayName() != NoAccountName {
		t.Errorf("a uid with no account name was refused or misnamed: %+v ok=%v", got, ok)
	}
	if good.DisplayName() != good.Username {
		t.Errorf("DisplayName = %q, want the account name %q", good.DisplayName(), good.Username)
	}
	mac := Caller{OS: "darwin", UID: "501", Username: "u", VerifiedBy: VerifiedByPcblistN, Cookie: "9001"}
	if _, ok := CallerFrom(WithCaller(context.Background(), mac)); !ok {
		t.Fatal("a complete darwin caller was refused")
	}
	for _, cookie := range []string{"0", ""} {
		m := mac
		m.Cookie = cookie
		if _, ok := CallerFrom(WithCaller(context.Background(), m)); ok {
			t.Errorf("a darwin caller with cookie %q (no so_gencnt) was accepted", cookie)
		}
	}
	bad := map[string]func(*Caller){
		"no os":           func(c *Caller) { c.OS = "" },
		"unknown source":  func(c *Caller) { c.VerifiedBy = "request-body" },
		"no source":       func(c *Caller) { c.VerifiedBy = "" },
		"zero cookie":     func(c *Caller) { c.Cookie = "0" },
		"nocookie":        func(c *Caller) { c.Cookie = "18446744073709551615" },
		"text cookie":     func(c *Caller) { c.Cookie = "abc" },
		"no uid or sid":   func(c *Caller) { c.UID = "" },
		"no uid, no name": func(c *Caller) { c.UID, c.Username = "", "" },
		"uid and sid":     func(c *Caller) { c.SID = "S-1-5-21-1-2-3" },
		"negative uid":    func(c *Caller) { c.UID = "-1" },
		"uid over 32 bit": func(c *Caller) { c.UID = "4294967296" },
		"sid not a sid":   func(c *Caller) { c.UID, c.SID = "", "root" },
	}
	for name, mutate := range bad {
		c := good
		mutate(&c)
		if _, ok := CallerFrom(WithCaller(context.Background(), c)); ok {
			t.Errorf("%s: an incomplete caller was accepted", name)
		}
	}
	if _, ok := CallerFrom(context.Background()); ok {
		t.Error("a context with no caller produced one")
	}
	if caller("1").Key() == caller("2").Key() || win.Key() != "sid:S-1-5-21-1-2-3-1001" {
		t.Error("caller keys do not separate principals")
	}
}

// fixture is a small tree shaped like cilock's: a root with process flags, a
// group with a persistent flag, runnable leaves, a runnable parent with a
// child, and a hidden command.
type fixture struct {
	runs     map[string]int
	seen     map[string]string
	children []*exec.Cmd
}

func (fx *fixture) tree() *cobra.Command {
	root := &cobra.Command{Use: "cilock", SilenceErrors: true}
	root.PersistentFlags().String("log-level", "info", "process flag")
	run := func(name string) func(*cobra.Command, []string) error {
		return func(c *cobra.Command, args []string) error {
			fx.runs[name]++
			who := "none"
			if cl, ok := CallerFrom(c.Context()); ok {
				who = cl.Key()
			}
			v, _ := c.Flags().GetString("policy")
			fx.seen[name] = fmt.Sprintf("policy=%s args=%s caller=%s", v, strings.Join(args, "|"), who)
			if f := c.Flag("platform-url"); f != nil {
				fx.seen[name+".platform"] = f.Value.String()
			}
			if f := c.Flag("archivista-server"); f != nil {
				fx.seen[name+".archivista"] = f.Value.String()
			}
			fmt.Fprintf(c.OutOrStdout(), `{"tool":%q,"caller":%q}`, name, who)
			return nil
		}
	}
	group := &cobra.Command{Use: "policy"}
	group.PersistentFlags().String("platform-url", "", "inherited")
	group.PersistentFlags().String("archivista-server", "", "inherited")
	validate := &cobra.Command{Use: "validate", RunE: run("validate")}
	validate.Flags().String("policy", "", "policy file")
	validate.Flags().StringSlice("keys", nil, "keys")
	validate.Flags().Bool("strict", false, "strict")
	validate.Flags().Int("depth", 0, "depth")
	validate.Flags().String("out", "", "writes a file")
	validate.Flags().String("unreviewed", "", "added after the review")
	validate.Flags().String("secret", "", "hidden")
	_ = validate.Flags().MarkHidden("secret")
	_ = validate.MarkFlagRequired("policy")
	bind := &cobra.Command{Use: "bind", RunE: run("bind"), Args: cobra.ArbitraryArgs}
	bind.Flags().String("policy", "", "policy")
	pushgate := &cobra.Command{Use: "pushgate", RunE: run("bind pushgate"), Args: cobra.NoArgs}
	bind.AddCommand(pushgate)
	group.AddCommand(validate, bind)
	signCmd := &cobra.Command{Use: "sign", RunE: run("sign")}
	leaky := &cobra.Command{Use: "leaky", RunE: func(c *cobra.Command, _ []string) error {
		fx.runs["leaky"]++
		fx.seen["leaky"] = os.Getenv("HOME") + "|" + os.Getenv("DAEMON_ONLY")
		_ = os.Setenv("LEAKED_BY_CALL", "1")
		fmt.Print(`{"direct":true}`)
		return os.WriteFile(filepath.Join(os.Getenv("HOME"), "pin"), []byte("x"), 0o600)
	}}
	boom := &cobra.Command{Use: "boom", RunE: func(*cobra.Command, []string) error {
		fx.seen["boom"] = os.Getenv("HOME")
		panic("parser fell over")
	}}
	slow := &cobra.Command{Use: "slow", RunE: func(c *cobra.Command, _ []string) error {
		who := "none"
		if cl, ok := CallerFrom(c.Context()); ok {
			who = cl.Key()
		}
		fmt.Printf("start %s\n", who)
		time.Sleep(2 * time.Millisecond)
		fmt.Fprintf(c.OutOrStdout(), "end %s\n", who)
		return nil
	}}
	// flood prints three times the output cap, then reports the largest
	// file under its HOME (the call's directory): output past the cap must
	// be drained, never stored.
	flood := &cobra.Command{Use: "flood", RunE: func(c *cobra.Command, _ []string) error {
		chunk := strings.Repeat("x", 64<<10)
		for n := 0; n < 3*maxOutputBytes; n += len(chunk) {
			fmt.Print(chunk)
		}
		var largest int64
		_ = filepath.WalkDir(os.Getenv("HOME"), func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if info, err := d.Info(); err == nil && info.Size() > largest {
					largest = info.Size()
				}
			}
			return nil
		})
		fmt.Fprintf(c.ErrOrStderr(), "largest=%d", largest)
		return nil
	}}
	// spawn starts a child that inherits os.Stdout (the call's output pipe)
	// and outlives the command, the way a command handing its stdout to a
	// helper would.
	spawn := &cobra.Command{Use: "spawn", RunE: func(c *cobra.Command, _ []string) error {
		child := exec.Command("/bin/sleep", "30") // the sandbox has no PATH
		child.Stdout = os.Stdout
		if err := child.Start(); err != nil {
			return err
		}
		fx.children = append(fx.children, child)
		fmt.Print(`{"spawned":true}`)
		return nil
	}}
	// hang waits on its context and nothing else.
	hang := &cobra.Command{Use: "hang", RunE: func(c *cobra.Command, _ []string) error {
		<-c.Context().Done()
		return c.Context().Err()
	}}
	root.AddCommand(leaky, boom, slow, flood, spawn, hang)
	hidden := &cobra.Command{Use: "_serve", Hidden: true, RunE: run("_serve")}
	root.AddCommand(group, signCmd, hidden)
	return root
}

func newFixture() *fixture { return &fixture{runs: map[string]int{}, seen: map[string]string{}} }

var fixtureTable = map[string]Entry{
	"policy validate": {Class: Live, Reason: "reads and verifies",
		Allow:  []string{"policy", "keys", "strict", "depth", "platform-url", "archivista-server", ArgsProperty},
		Refuse: map[string]string{"out": "writes the caller's filesystem"}},
	"policy bind":          {Class: Live, Reason: "test", Allow: []string{"policy", ArgsProperty}},
	"policy bind pushgate": {Class: Live, Reason: "test"},
	"leaky":                {Class: Live, Reason: "test"},
	"boom":                 {Class: Live, Reason: "test"},
	"slow":                 {Class: Live, Reason: "test"},
	"flood":                {Class: Live, Reason: "test"},
	"spawn":                {Class: Live, Reason: "test"},
	"hang":                 {Class: Live, Reason: "test"},
	"sign":                 {Class: Deferred, Reason: "signs"},
}

// LiveToolNames is the set P06 serves an unregistered caller beyond the
// structural routes, so it is read from the reviewed table: every live tool
// and nothing else, deferred and unclassified tools excluded.
func TestLiveToolNamesIsExactlyTheLiveClass(t *testing.T) {
	reg, err := Build(newFixture().tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(reg.LiveToolNames(), ",")
	if want := "boom,flood,hang,leaky,policy_bind,policy_bind_pushgate,policy_validate,slow,spawn"; got != want {
		t.Errorf("LiveToolNames = %s, want %s", got, want)
	}
}

func TestBuildDerivesOneToolPerRunnableCommand(t *testing.T) {
	reg, err := Build(newFixture().tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(reg.Tools()))
	for _, tl := range reg.Tools() {
		names = append(names, tl.Name)
	}
	if got := strings.Join(names, ","); got != "_serve,boom,flood,hang,leaky,policy_bind,policy_bind_pushgate,policy_validate,sign,slow,spawn" {
		t.Fatalf("tools = %s", got)
	}
	v, _ := reg.Tool("policy_validate")
	props := v.InputSchema["properties"].(map[string]any)
	for _, want := range []string{"policy", "keys", "strict", "depth", "platform-url", ArgsProperty} {
		if _, ok := props[want]; !ok {
			t.Errorf("policy_validate schema lacks %q", want)
		}
	}
	for _, never := range []string{"log-level", "secret", "help"} {
		if _, ok := props[never]; ok {
			t.Errorf("policy_validate schema carries %q", never)
		}
	}
	if props["strict"].(map[string]any)["type"] != "boolean" || props["depth"].(map[string]any)["type"] != "integer" ||
		props["keys"].(map[string]any)["type"] != "array" {
		t.Errorf("flag types not mapped: %v", props)
	}
	if req, _ := v.InputSchema["required"].([]string); len(req) != 1 || req[0] != "policy" {
		t.Errorf("required = %v", v.InputSchema["required"])
	}
	if pg, _ := reg.Tool("policy_bind_pushgate"); pg.InputSchema["properties"].(map[string]any)[ArgsProperty] != nil {
		t.Error("a NoArgs command offers positional args")
	}
	if s, _ := reg.Tool("_serve"); s.Class != Deferred || !strings.HasPrefix(s.Reason, "unclassified") {
		t.Errorf("an unclassified command is %s (%s), not deferred", s.Class, s.Reason)
	}
}

// A child flag that shadows an ancestor's persistent flag is the one cobra
// parses, so it is the one the schema describes: its type, its required
// annotation, and its hidden bit.
func TestNearestFlagDefinitionWins(t *testing.T) {
	root := &cobra.Command{Use: "cilock"}
	parent := &cobra.Command{Use: "group"}
	parent.PersistentFlags().Bool("mode", false, "parent bool")
	parent.PersistentFlags().String("keep", "", "parent visible")
	child := &cobra.Command{Use: "leaf", Run: func(*cobra.Command, []string) {}}
	child.Flags().String("mode", "", "child string")
	_ = child.MarkFlagRequired("mode")
	child.Flags().String("keep", "", "child hidden")
	_ = child.Flags().MarkHidden("keep")
	parent.AddCommand(child)
	root.AddCommand(parent)
	reg, err := Build(root, map[string]Entry{"group leaf": {Class: Live, Reason: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := reg.Tool("group_leaf")
	props := tool.InputSchema["properties"].(map[string]any)
	if got := props["mode"].(map[string]any)[keyType]; got != TypeString {
		t.Errorf("shadowed --mode is %v, want the child's string", got)
	}
	if req, _ := tool.InputSchema["required"].([]string); len(req) != 1 || req[0] != "mode" {
		t.Errorf("required = %v, want the child's [mode]", tool.InputSchema["required"])
	}
	if _, ok := props["keep"]; ok {
		t.Error("a hidden child flag exposed the parent's flag of the same name")
	}
}

func TestBuildRefusesAmbiguousTrees(t *testing.T) {
	collide := func() *cobra.Command {
		root := &cobra.Command{Use: "cilock"}
		a := &cobra.Command{Use: "a", Run: func(*cobra.Command, []string) {}}
		a.AddCommand(&cobra.Command{Use: "b", Run: func(*cobra.Command, []string) {}})
		root.AddCommand(a, &cobra.Command{Use: "a_b", Run: func(*cobra.Command, []string) {}})
		return root
	}
	reserved := func() *cobra.Command {
		root := &cobra.Command{Use: "cilock"}
		root.AddCommand(&cobra.Command{Use: "status", Run: func(*cobra.Command, []string) {}})
		return root
	}
	argsFlag := func() *cobra.Command {
		root := &cobra.Command{Use: "cilock"}
		c := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
		c.Flags().String(ArgsProperty, "", "")
		root.AddCommand(c)
		return root
	}
	for name, tree := range map[string]func() *cobra.Command{"collision": collide, "reserved": reserved, "args flag": argsFlag} {
		if _, err := Build(tree(), nil); err == nil {
			t.Errorf("%s: Build accepted the tree", name)
		}
	}
}
