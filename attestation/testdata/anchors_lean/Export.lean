/-
Exports the anchor contract's Lean model as vectors for
attestation/anchor_lean_differential_test.go (design doc row D15-h, lane D15-6).

The model is FedRAMP/Cilock/Anchors.lean in aflock-ai/fedramp-lean at the commit in
PIN. To regenerate vectors.jsonl after the model changes: take that file at the new
commit, drop its `import FedRAMP.Core` line (the model uses nothing from it), append
this file, run `lean` on the result, write its stdout to vectors.jsonl and the commit
to PIN. Lean checks every theorem of the model on the way, so a model that no longer
proves does not export.

Each `subject` line is one grid subject with the model's `honoured` and `accepting`;
each `lands` line pairs a model-honoured anchor with a model-accepting subject.
-/
open FedRAMP.Cilock.Anchors

def kindName : Kind → String
  | .imageRegistryManifest => "image-registry-manifest"
  | .imageConfig => "image-config"
  | .gitCommit => "git-commit"

def algName : Alg → String
  | .sha1dc => "sha1"
  | .sha256 => "sha256"
  | .sha512 => "sha512"

def b (x : Bool) : String := if x then "true" else "false"

def subjJson (s : Subject) : String :=
  "{\"attestor\":\"" ++ s.attestor ++ "\",\"prefix\":\"" ++ s.pfx ++ "\",\"kind\":\"" ++ kindName s.id.kind ++
  "\",\"alg\":\"" ++ algName s.id.alg ++ "\",\"value\":\"" ++ s.id.value ++ "\"}"

def h40 : String := "0e278f188a0000000000000000000000000000aa"
def h64 : String := "1111111111111111111111111111111111111111111111111111111111111111"
def hub : String := hubValues.head!

def ids : List Identity :=
  [⟨.gitCommit, .sha1dc, h40⟩, ⟨.gitCommit, .sha256, h64⟩, ⟨.gitCommit, .sha256, hub⟩,
   ⟨.imageConfig, .sha256, h64⟩, ⟨.imageConfig, .sha1dc, h40⟩, ⟨.imageConfig, .sha256, hub⟩,
   ⟨.imageConfig, .sha512, h64⟩,
   ⟨.imageRegistryManifest, .sha256, h64⟩, ⟨.imageRegistryManifest, .sha1dc, h40⟩]

def keys : List (String × String) :=
  (registry.map fun r => (r.attestor, r.pfx)) ++ [("git", "parenthash:"), ("oci", "imagetag:")]

def subjects : List Subject :=
  keys.flatMap fun (a, p) => ids.map fun i => ⟨a, p, i⟩

def honourLines : List String :=
  subjects.map fun s =>
    "{\"case\":\"subject\",\"subject\":" ++ subjJson s ++ ",\"honoured\":" ++ b (honoured s) ++
    ",\"accepting\":" ++ b (accepting s) ++ "}"

def landLines : List String :=
  (subjects.filter honoured).flatMap fun a =>
    (subjects.filter accepting).map fun s =>
      "{\"case\":\"lands\",\"anchor\":" ++ subjJson a ++ ",\"subject\":" ++ subjJson s ++
      ",\"lands\":" ++ b (lands a s) ++ "}"

#eval IO.println (String.intercalate "\n" (honourLines ++ landLines))
