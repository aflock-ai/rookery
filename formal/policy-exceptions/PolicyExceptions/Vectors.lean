/-
  PolicyExceptions.Vectors: the model writes the Go differential test's table.

  Every case is the worked example's policy and change with a choice on each of
  five axes: observation, step evidence, policy-addition attestations,
  policy-exception attestations and clock. Index 0 of every axis is the base,
  a change a valid exception lets through; the cases are every choice that
  differs from the base on at most two axes (the radius-2 Hamming ball), so
  each value meets every other axis's values once. The expected verdict is `evaluate`'s, never written
  by hand. `attestation/policy/formal_policy_exceptions_differential_test.go`
  rebuilds each case in Go and holds the engine's decision to it.

  The committed table is a build input: PolicyExceptions/Gate.lean fails the
  build when it differs from what this file renders.
  Regenerate: lake env lean --run PolicyExceptions/Vectors.lean
-/
import PolicyExceptions.Model
import PolicyExceptions.Root

namespace PolicyExceptions.Vectors

open PolicyExceptions

def q (s : String) : String := "\"" ++ s ++ "\""
def nats (ns : List Nat) : String := "[" ++ ",".intercalate (ns.map toString) ++ "]"
def arr (xs : List String) : String := "[" ++ ",".intercalate xs ++ "]"

def signerJ (s : Signer) : String :=
  "{\"id\":" ++ toString s.id ++ ",\"person\":" ++ toString (s.kind == .person) ++ "}"
def keyJ (k : Key) : String := nats [k.head, k.tree, k.base]

def waiverJ : Option Waiver → String
  | none => "null"
  | some w => "{\"functionaries\":" ++ arr (w.functionaries.map signerJ) ++ ",\"maxTtl\":" ++
      toString w.maxTtl ++ ",\"separate\":" ++ toString w.separate ++ "}"

def stepJ (st : Step) : String :=
  "{\"name\":" ++ toString st.name ++ ",\"functionaries\":" ++ arr (st.functionaries.map signerJ) ++
  ",\"cls\":" ++ (match st.cls with | none => "null" | some k => toString k) ++
  ",\"waiver\":" ++ waiverJ st.waiver ++ "}"

def requesterJ : Requester → String
  | .self_ => q "self"
  | .named f => signerJ f

/-- The classes the table can name; `requesters` is a function, so it is
written out over these. -/
def classes : List Nat := [5, 6]

def policyJ (p : Policy) : String :=
  "{\"steps\":" ++ arr (p.steps.map stepJ) ++ ",\"requesters\":{" ++
  ",".intercalate (classes.map fun k => q (toString k) ++ ":" ++ arr ((p.requesters k).map requesterJ)) ++ "}}"

def obsJ : Observed → String
  | .complete ps => "{\"complete\":true,\"paths\":" ++ nats ps ++ "}"
  | .incomplete => "{\"complete\":false,\"paths\":[]}"

def evidenceJ (e : Evidence) : String :=
  "{\"step\":" ++ toString e.step ++ ",\"signer\":" ++ signerJ e.signer ++ ",\"key\":" ++ keyJ e.key ++ "}"
def additionJ (r : Addition) : String :=
  "{\"cls\":" ++ toString r.cls ++ ",\"signer\":" ++ signerJ r.signer ++ ",\"commit\":" ++ toString r.commit ++ "}"
def exceptionJ (e : Exception) : String :=
  "{\"step\":" ++ toString e.step ++ ",\"signer\":" ++ signerJ e.signer ++ ",\"key\":" ++ keyJ e.key ++
  ",\"signedAt\":" ++ toString e.signedAt ++ ",\"expires\":" ++ toString e.expires ++ "}"

def verdictJ : Verdict → String
  | .allow => "{\"verdict\":\"allow\",\"steps\":[]}"
  | .held ns => "{\"verdict\":\"held\",\"steps\":" ++ nats ns ++ "}"
  | .refusedMissing ns => "{\"verdict\":\"refused-missing\",\"steps\":" ++ nats ns ++ "}"
  | .refusedIncomplete => "{\"verdict\":\"refused-incomplete\",\"steps\":[]}"

/-! ## The world: the worked example's policy, change and class map -/

def bob : Signer := ⟨2, .person⟩         -- a person the waiver names; owns the pushing agent
def carol : Signer := ⟨3, .person⟩       -- a person the policy names nowhere
def key1 : Key := ⟨100, 200, 300⟩
def chg : Change := ⟨key1, [100, 101], 7, 2⟩
def cmap : ClassMap := [(1, 5)]

/-! ## The axes -/

def observations : List Observed := [.complete [1], .complete [9], .incomplete]

def evidences : List (List Evidence) :=
  [ [⟨11, agentA, key1⟩],
    [],
    [⟨11, agentA, key1⟩, ⟨12, alice, key1⟩, ⟨10, alice, key1⟩] ]

def additionSets : List (List Addition) :=
  [ [], [⟨6, agentA, 100⟩], [⟨6, agentA, 101⟩], [⟨6, agentB, 100⟩], [⟨6, agentA, 999⟩],
    [⟨5, agentA, 100⟩], [⟨6, alice, 100⟩] ]

def exceptionSets : List (List Exception) :=
  [ [⟨10, alice, key1, 40, 90⟩],                 -- valid
    [],
    [⟨10, alice, key1, 40, 50⟩],                 -- expires exactly now
    [⟨10, alice, key1, 60, 90⟩],                 -- signed after now
    [⟨10, alice, key1, 50, 90⟩],                 -- signed exactly now
    [⟨10, alice, key1, 40, 9999⟩],               -- valid now, past the TTL cap at 150
    [⟨10, alice, ⟨101, 200, 300⟩, 40, 90⟩],      -- another head
    [⟨10, alice, ⟨100, 201, 300⟩, 40, 90⟩],      -- another tree
    [⟨10, alice, ⟨100, 200, 301⟩, 40, 90⟩],      -- another base
    [⟨10, bob, key1, 40, 90⟩],                   -- the pusher's owner, waiver is separate
    [⟨10, carol, key1, 40, 90⟩],                 -- a person the waiver does not name
    [⟨10, agentA, key1, 40, 90⟩],                -- an agent
    [⟨12, alice, key1, 40, 90⟩],                 -- a step with no waiver
    [⟨11, alice, key1, 40, 90⟩] ]                -- a machine step with no waiver

def clocks : List Nat := [50, 150]

def idx (n : Nat) : List Nat := List.range n

/-- The radius-2 ball around the all-zero (base) choice. -/
def ball : List (List Nat) :=
  let sizes := [clocks.length, observations.length, evidences.length, additionSets.length,
    exceptionSets.length]
  let all := sizes.foldr (fun n acc => (idx n).flatMap fun i => acc.map (i :: ·)) [[]]
  all.filter fun v => (v.filter (· != 0)).length ≤ 2

def pick {α} [Inhabited α] (xs : List α) (i : Nat) : α := xs.getD i default

instance : Inhabited Observed := ⟨.incomplete⟩

/-- Cases three axes from the base, where the ball cannot reach: the pusher
asks for class 5, which names no requester, on a change that touches no
class-5 path and carries no exception. Accepting it would hold step 10. -/
def extraCases : List (Nat × Observed × List Evidence × List Addition × List Exception) :=
  [ (50, .complete [9], [⟨11, agentA, key1⟩], [⟨5, agentA, 100⟩], []),
    (50, .complete [9], [⟨11, agentA, key1⟩], [⟨6, agentA, 100⟩], []) ]

def cases : List (Nat × Observed × List Evidence × List Addition × List Exception) :=
  ball.map (fun v =>
    (pick clocks (pick v 0), pick observations (pick v 1), pick evidences (pick v 2),
      pick additionSets (pick v 3), pick exceptionSets (pick v 4))) ++ extraCases

/-- The base is a change a valid exception lets through. -/
example : evaluate ⟨pol, cmap, .complete [1], 50, chg⟩ ⟨[⟨11, agentA, key1⟩], [], [⟨10, alice, key1, 40, 90⟩]⟩
    = .allow := by decide

def caseJ (c : Nat × Observed × List Evidence × List Addition × List Exception) : String :=
  let (now, o, ev, ad, ex) := c
  let x : Ctx := ⟨pol, cmap, o, now, chg⟩
  let a : Atts := ⟨ev, ad, ex⟩
  "{\"now\":" ++ toString now ++ ",\"obs\":" ++ obsJ o ++ ",\"evidence\":" ++ arr (ev.map evidenceJ) ++
  ",\"additions\":" ++ arr (ad.map additionJ) ++ ",\"exceptions\":" ++ arr (ex.map exceptionJ) ++
  ",\"want\":" ++ verdictJ (evaluate x a) ++ "}"

def json : String :=
  "{\"source\":\"subtrees/rookery/formal/policy-exceptions/PolicyExceptions/Vectors.lean\",\n" ++
  "\"policy\":" ++ policyJ pol ++ ",\n" ++
  "\"map\":" ++ arr (cmap.map fun e => nats [e.1, e.2]) ++ ",\n" ++
  "\"change\":{\"key\":" ++ keyJ chg.key ++ ",\"lineage\":" ++ nats chg.lineage ++ ",\"pusher\":" ++
    toString chg.pusher ++ ",\"owner\":" ++ toString chg.pusherOwner ++ "},\n" ++
  "\"cases\":[\n" ++ ",\n".intercalate (cases.map caseJ) ++ "]}\n"

/- Staleness gate, run by PolicyExceptions.Gate with the path it resolves
when it runs, so a moved checkout reads its own table (#13969). -/
def staleGate (path : System.FilePath) : IO Unit := do
  unless (← IO.FS.readFile path) == json do
    throw <| IO.userError s!"{path} is stale; regenerate: lake env lean --run PolicyExceptions/Vectors.lean"

end PolicyExceptions.Vectors

def main : IO Unit :=
  IO.FS.writeFile (project_root% / "vectors" / "policy-exceptions.json") PolicyExceptions.Vectors.json
