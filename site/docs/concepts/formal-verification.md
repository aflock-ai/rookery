---
title: Formal verification
sidebar_position: 17
---

# Formal verification

Some of the checks a verifier runs are written down twice: once as code, and
once as a **model**, a small description of the rules in a language called
Lean. Lean is a proof assistant. A **proof** is an argument Lean checks step by
step, so a proved statement cannot be wrong about the model, only about whether
the model matches the world.

A model on its own guards nothing; the risk is in the gap between the model and
the code. So each model here also **writes the tests** for the real code. The
model computes the expected answer for every test case, the test runs the real
verifier on a real input, and the two must agree. If anyone edits the model
without regenerating the tests, the build fails.

Three terms come up below:

- A **spec** is the list of rules the model states, each as a numbered
  requirement such as "the verifier MUST refuse a receipt whose sandbox allows
  networking".
- **MC/DC** (modified condition/decision coverage) means every requirement is,
  in at least one test case, the *only* rule that is broken. That proves each
  check in the code is actually exercised and actually decides the answer.
- A **mutant** is a copy of the code with one deliberate bug. Running the tests
  against mutants measures whether they catch real mistakes.

## Mac launch receipts

When an agent runs on a Mac node, the node starts it in a box: a launchd job
with a Seatbelt sandbox. The node then signs a **launch receipt** saying how
the box was built and what it read back from it. A verifier credits the receipt
only if every rule holds: the box is the published one, the job is that box's
own, only the node can start it, the node itself read the sandbox and found
networking and the protected paths denied, the agent runs as its own non-root
user, and the receipt does not claim more coverage than it has.

**What is guaranteed.** The model proves that a receipt is credited exactly
when every one of its requirements holds. It also proves something about which
process the sandbox reading is about. On a Mac, the launchd job's own process
is the observer that watches the agent, not the agent, and it runs
unsandboxed. The receipt therefore carries the agent's process id separately,
and the model proves a credited receipt's sandbox reading always names the
agent and never the observer.

**How it reaches the code.** The model writes 2,969 test cases. Each changes
one or two fields of a valid receipt (every value of every field, and every
pair of fields), signs it, and runs the real verifier, checking exactly which
rows refuse it. Every requirement is the sole cause of a refusal in at least
one case, except two that another requirement always reports alongside.

**A worked example.** Case `agentPid=4242+sbPid=4242` is a receipt whose job
is process 4242, and which says the agent is also 4242 and that the sandbox was
read on 4242. Everything else is valid. It is refused under the job row (B4),
because the "agent" it names is the observer. That is the case that proves the
observer rule is checked on its own: no other rule is broken.

**What is not covered.**

- **Lineage.** The rules also require the agent to be a descendant of the
  observer, as Endpoint Security saw it. No receipt field records that today,
  so no verifier can check it, and the model proves the verifier credits a
  receipt whose agent is not a descendant. The tests for that case are marked
  as expected failures until the field exists. Until then, no Mac receipt is
  credited at all.
- **Order.** The sandbox must be applied before the agent says hello. No field
  records the order.
- **The rows Linux shares** (the signature, the node's registration, the
  session key, the receipt time) are held at valid values, not varied.
- **Which reason.** The tests check which row refuses, not the wording.
- **The node's own checks** before it signs are not modelled.

When the tests were first run, an independent reviewer wrote 12 mutants
without seeing them. The tests caught 10. The two misses were fields the model
lacked (a source string that looks like the node's, and a root agent); both
fields were added, and the extended tests catch all 12.

For the full list of requirements, each tied to its proof, its test case and
the code it constrains, see the generated specification, `SPEC.md`, in the
`formal/receipt-v5` directory of the source repository.

## The Linux fanotify tracer never stalls the build

On Linux, cilock can watch a build's file reads with fanotify. For each file the
build opens, the kernel pauses the build's `open()` and asks cilock for
permission; cilock reads the file, records its digest, and answers "allow". The
kernel never gives up waiting on its own, so a question cilock never answers
stops the build for good.

**What is guaranteed.** For every kind of event cilock can be handed, the model
proves that a permission question is answered exactly once and as the last
thing cilock does with it; that a plain notification is never answered; that
nothing before the answer can take unbounded time (reading the file has a time
limit, and the answer goes out even when the read never finishes); that cilock's
own file opens are answered without touching any file, so cilock never waits on
itself; and that cilock never reads a file it must not, such as another
program's or a pipe, which would steal the pipe's data or hang.

**How it reaches the code.** The model lists every combination of the eight facts
the code decides on, 2,688 of them, and proves the list is complete. It writes
one test case per combination. Each case builds a real event and runs the real
handler, then checks how many answers it wrote, whether it read the file, and
how long it took.

**A worked example.** Case `self=true+file=fifo` is a permission question about
a pipe, asked by cilock's own process. The expected result is one answer and no
read: the model's rule is that cilock answers its own questions without
touching the file, and never reads a pipe.

**What is not covered.**

- **Facts taken as given.** How the kernel and Go's runtime behave, and that
  looking up a file's metadata returns promptly. That last one is false on a
  stalled network filesystem.
- **Getting the question to cilock.** The part of cilock that collects the
  questions is modelled too, with 12 generated cases against a fake kernel. The
  model found that a failed collector left the build hung on its next open, and
  the code was fixed for it (#15605).
- **Whether every read ends up in the attestation with the right digest.** That
  is a separate model, still to come, as are the other two Linux tracers.

## cilock records, it does not judge

cilock runs inside your build and signs what it saw. A service that later
decides whether the build is affected by a vulnerability may hold private
data cilock never sees: which files belong to which package version, which
versions a vulnerability affects, which files a fix changed. A model checks
that this split is safe.

**What is guaranteed.** The decision is always "the service, applied to what
cilock signed", and cilock's half takes none of the private data, so two
services with different data get the same attestation of the same build.
Recording everything loses nothing: under plain assumptions about the tracer
(it records what the build did, and says so when it could not), every fact the
decision rests on can be computed from the attestation. And a client that
filters what it records is never free. If the filter uses the private data,
for example by hashing only files the service already knows, then anyone
holding a build and its attestation learns, file by file, what the service
knows. Even filters built only from public knowledge can make the decision
wrong.

**A worked example.** A Go build links a dependency from its compiled cache
and never opens the dependency's source. The only trace of the dependency is
one read of a cache object. A cilock that skipped reads under cache
directories (an optimisation cilock used to make) signs an attestation with
no such read, and the service concludes the dependency was never used. With
the read recorded, the service sees the cache was warm and does not make that
claim.

**How it reaches the code.** Two tests run on every change to cilock: one
reads the list of modules linked into the cilock binary and fails if any
belongs to the private service, and one scans cilock's source and data files
for the service's private data formats.

**What is not covered.** The cost of recording everything, timing and other
side channels, what an attestation reveals about your build to the service
that reads it, and whether the tracer's assumptions hold: those are inputs to
the model, not results of it.

## Agent sessions are append-only, and removing text keeps the proof

A coding agent's session is kept as a log. Every line the agent's tool writes
is a **record**, and every record keeps a **fingerprint**, a salted hash, even
after its text is removed. A **tree head** is a short value that pins every
fingerprint so far. When the agent runs tests, asks for a review or pushes, it
signs the current tree head into that action's evidence.

The model proves that the log only grows (a later tree head always agrees with
an earlier one), that the context of an action is exactly the records written
since the previous action, and that **redaction**, removing a record's text,
changes no fingerprint and no tree head, so every signature over the session
still checks while the removed text can no longer be read or found by search.
It also proves that a deleted session cannot be read at all, that nobody reads
another customer's sessions, and that the check run on a push decides only from
tree heads: what a session says about itself never makes an agent look more
trusted, and a person's push is never held up by it.

**A worked example.** A session has two records and the push gate has seen its
tree head. The agent writes two more records and pushes, signing the new tree
head. The gate lets the push through: the new head starts with the old one. If
the agent had rewritten its second record before pushing, the new head would
not start with the old one, and the gate refuses the push in Block mode (and
warns in Warn mode).

**How it reaches the code.** Not yet: the model was written before the code it
describes. The capture code will come with tests the model generates.

**What is not covered.** Whether the hash function is collision-resistant,
whether the agent's tool wrote its transcript honestly, the times between two
signed actions (they come from the tool), and the secret scanner's coverage,
which is an assumption the model shows is necessary: a scanner that misses a
secret lets it through.

## Compute workspaces stay inside their budget, and usage does not depend on read order

A **workspace** is a build machine the platform starts in a customer's own
cloud account. A person asks for it to run or stop; a background process, the
**reconciler**, makes the cloud match, and writes down every answer the cloud
gives as an **observation** it never edits. The budget says how many
workspaces may run at once.

The model proves that, whatever order people start and stop workspaces in and
whatever the cloud does in between, no more machines run than the budget
allows, as long as the reconciler re-checks a workspace's version number just
before it starts a machine. It also proves that two people changing one
workspace at the same moment cannot overwrite each other unseen, and that the
usage the platform charges against the budget is the same whatever order the
observations were read in, and does not change when an observation is read
twice.

**A worked example.** The budget allows one running workspace. A reconciler
pass reads workspace A as "asked to run", then the person stops it, then the
pass looks at the cloud, sees the machine stopped, and starts it anyway,
because it acts on what it read first. The stop already gave A's place in the
budget back, so workspace B starts too: two machines run on a budget of one.
The model finds this seven-step sequence, and proves that a version check
before the start rules it out.

**How it reaches the code.** For usage, the model writes over a thousand test
cases, each a short log of cloud answers with the runs the model expects, and
the tests run against the real usage code on every build. The cases are proved
to take every branch of that code; two deliberate bugs in it fail 384 and 80
cases. The rest of the model reaches the code through a table that names, for
every field, the code it stands for; its tests come with the code that is
still being written.

**What is not covered.** Clocks: the model has a single clock, and the real
system stamps times on two kinds of machine. The model also shows that one
claim made for usage is false: a run whose start time arrives only on a "stopped"
answer that follows a "stopping" answer without one is not counted at all.
That is a known gap in the code, not in the proof.

## A feature switch is decided one way, and a failed lookup is never permissive

A **control** is a switch the platform owns: a feature flag, a kill switch, a
capability a customer pays for, or a guard such as "require a fresh passkey".
Its value comes from a ladder of checks. Some checks can only **remove**
something (the plan or licence does not include it, an operator threw the kill
switch, the calling application does not declare the control, the control was
retired); these are called ceilings. Below them, the most specific override
wins (this tenant and this application, then this tenant, then this application,
then everyone), then targeting rules and a percentage rollout, then a release
milestone, then the default. Each control also has a **safe value**, the answer
it gives when in doubt: a capability is safe off, and a guard is safe on.

The model writes that ladder as one function and proves, for every input and not
for samples, that:

- a ceiling always wins: whatever an override, a rule or a default says, a control
  the customer has not bought, or that an operator has killed, answers its safe
  value, and nothing written in the database can sell a control;
- a guard is never turned off by a ceiling or by a failed lookup: killing a guard
  denies the guarded action instead of removing the guard;
- when a lookup the decision needs fails (the override store, the licence, the
  release schedule), the answer is the safe value with an error, never a default
  that might be more permissive;
- a licence that lapses can only narrow a feature to read-only, never switch on
  what a ceiling or the customer switched off, and never touches sign-in,
  recovery, audit or export;
- two inputs that differ only in whether the install is hosted or self-hosted give
  the same answer, and a remote-config document that does not verify gives the
  safe value.

**A worked example.** A control guards a security step: it is **on**, and when the
platform is unsure it answers on, so the step is always checked. An operator
throws the control's kill switch to stop a misbehaving feature. A kill switch
forces a control **off**; for a guard that removes the check it protects, and
the platform then skips the step. The model requires the opposite: a kill on a
guard denies the guarded operation and keeps the guard on. The generated test
that runs the real evaluator on exactly this input is today an *expected
failure*: it is skipped with the rule it breaks and the work that fixes it, and
it starts failing the day the evaluator is fixed, so nobody can fix the code and
forget to update the model. (An earlier gap of the same family, a failed lookup of
a tenant's override falling through to the default, was closed in the code while
this model was written; its cases are now ordinary passes.)

**How it reaches the code.** The model writes a Go reference decision function and
three groups of tests. The first runs the reference function on 2,900 cases (the
accepting base, every single change, every pair of changes, and every pair of
ladder steps at once) and requires the answer Lean computed. The second runs the
platform's real evaluator, against a real database, on **every** input it can be
given, and requires both the answer of a model of what the code does today
(so the model of the code is itself checked) and the answer the design requires
(a failing case is an expected failure, strict in both directions). The third
lists each design rule the code violates elsewhere or does not yet implement,
each with the work that turns it on. A generated file that differs from what the
model renders fails the build.

**How well the tests catch bugs.** A person who had not seen the tests wrote 99
mutants of the reference function (one deliberate bug each: two ceilings swapped,
an off-by-one on a boundary, a failed read treated as absent). On the first run the tests caught 86 of 99. The ones that slipped through
were not holes in how the tests run but inputs the model had not thought to
vary (for example, two ceilings that fire at once, so a swapped order shows). Each
was added to the model, which regenerated the tests; they now catch all 99, and
103 of the 104 a second scorer wrote afterwards (the one left is a mutant that
behaves identically to the original).

**What is not covered.** Values are on or off; a typed setting runs through the
same ladder but is not modelled. The hash that assigns a tenant to a rollout
bucket, and the cryptography of licences and remote-config documents, are inputs
the model assumes rather than proves. Whether a part of the product honours the
answer (a screen that ignores "read-only") is outside it. The rules for who may
change a control, and the remote-config client, are proved as models, but the code
for them is not written yet, so no test runs against it. The licence resolver,
a second decision ladder in the code, is listed as a gap and not executed.

## Landing stacked changes

When one change includes the commits of an earlier change, Pushgate checks
the state of that earlier change before allowing the later one to land.
For example, if the earlier change is on hold, Pushgate refuses the later push
and leaves the main branch where it was. If the earlier change is waiting
to land, a repository enforcing the parent wait keeps the later change so
its author can retry it.

Lean computes the expected answers for five parent states with the wait on
and off. An eleventh case checks a change that would otherwise be refused
because it overlaps work on main. The parent wait still takes precedence. The
tests compare each answer with the real landing decision.
The proof starts from the parent state reported by the repository. The Git
history walk that discovers that state is tested separately.
