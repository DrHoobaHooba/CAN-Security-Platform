# Architecture and milestones

## Implemented foundation

```text
CLI -> validated profile -> explicit simulation or receive-only python-can source
                                      |
                           bounded synchronous receiver
                                      |
                           flushed JSONL -> stream profiler
                                                |
                                       JSON + HTML reports

JSONL -> schema/sequence/origin validation -> profiler -> offline report
ASC/TRC/candump -> bounded raw snapshot -> strict decoder/channel policy -> schema-2 JSONL
Completed summaries -> descriptive baseline comparison -> comparison JSON
JSONL + explicit baseline policy -> bounded per-stream checks -> evidence-referenced JSON/HTML
JSONL + explicit allowlist policy -> deterministic offline plan -> full JSONL/HTML previews
Saved artifacts + explicit external evidence -> consistency checks -> validation result
Reviewed plan + independent execution policy + authorization -> preflight
  -> baseline -> guarded/paced cases -> post-observation -> campaign journal + JSON/HTML
```

`transport.py` isolates adapter-specific initialization. PCAN requests passive mode at
open; SocketCAN relies on operator-attested external listen-only setup. Configuration
rejects unknown backends, unknown fields, unsupported settings and non-finite limits.
User/environment python-can configuration is ignored so it cannot change the selected
interface or inject hidden transport options.

There is deliberately no dynamic plugin framework, GUI, sibling-project dependency,
background receiver, automatic recovery or implicit mock. Passive and active adapters
are separate; adding campaigns does not add a send method to the passive source.
Each capture owns and shuts down one source. Expected errors become failed reports
with explicit details; cancellation retains partial evidence and cleanup errors.
Unexpected programming exceptions propagate rather than being presented as success.
An initial run manifest survives failures where final report creation is impossible.

Evidence records preserve decoded DLC in bytes (not encoded wire DLC), flags and
timestamps. Reports separate source clock timing from monotonic scheduling, and count
negative source-clock intervals. Memory scales with bounded stream count, not frame
count. Retained per-stream payload state contains only the previous payload.

## Offline planning and verification

`evidence.py` owns the shared streaming parser. A scan validates each record and feeds
the exact same raw bytes into the digest while profiling/selecting templates. Both the
legacy `capture.read_evidence` import and the existing JSONL schema remain supported.
Native receipts remain monotonic while backend-clock regressions remain observable.
Imported schema-2 records have no receipt clock: source lines and sequence preserve order.

## External text imports

`capture_formats.py` implements strict ASC/TRC/candump subsets without permissive
reader fallback. Unsupported dialects/events fail rather than disappearing silently.
`capture_import.py` bounds snapshot bytes, source lines/frames/channels and profiled
streams. Every frame is validated before channel filtering. Implicit multi-channel
merging is rejected; explicit selection counts exclusions. ASC relative deltas advance
before filtering; numeric offsets are not converted using ambiguous date/time headers.

Schema 1 remains the native capture format. Schema 2 retains source channel/line and
optional wire DLC, but forbids fabricated host receipt timestamps. Both share the same
frame model, profiler, planning reader and origin consistency checks. One evidence file
cannot mix schemas or imported channels. Imported FD remains offline-only.

Import bundles include a bounded raw `source.capture`, startup manifest and final
`import.json`, canonical evidence and standard reports. Completion is distinct from
copied-source completion and decoder completion. Failure/cancellation preserves partial
artifacts without claiming successful import; storage failure may prevent finalization.
Validation replays the copied source and canonical records; complete imports also require
matching statistics and end-of-input. Failed/cancelled validation is prefix-only.
Original-source verification requires an explicit path and a full byte-identical copy.
Raw hashes and hardware-origin labels do not establish authenticity or physical trust.
BLF/compressed inputs are deferred rather than relying on unbounded binary decoding.

## Planning and artifact consistency

`planning.py` defines an explicit, strict policy independent of hardware configuration.
Only allowlisted Classic CAN RX data templates are eligible; target IDs and formats are
never inferred as permission to transmit. The complete input is validated within an
explicit source-frame budget. Templates are bounded by target count; case count and
intended scheduling slots are checked before any output directory is created.
Inapplicable strategies are reported, and unmet budgets or targets are errors.

Generator `classic-data-v1` produces replay, pattern, seeded per-byte bit flip and
permitted length-boundary cases. Its seed selects bit rotation rather than depending
on Python's random-library implementation. A canonical JSON content hash excludes
filesystem paths, output directory names and creation times. It includes the source
byte hash, source mode, software/generator versions, policy, templates and complete cases.
Preview loading verifies the content hash and regenerates the cases. No execution
semantics, transport configuration or hardware authorization is implied by a plan.

`validation.py` dispatches capture/analysis, import, baseline, plan and campaign checks. Report validation
reuses the profiler and HTML renderer rather than a second interpretation of statistics.
Plan validation reuses the generator and preview renderers. Explicit source verification
is optional for self-contained plans and mandatory for externally referenced analyses.
Metadata-supplied external paths are never followed; local artifact symlink escapes
are rejected. Capture validation distinguishes consistent partial failed/cancelled
artifacts from completed execution and reports unprofiled trailing evidence records.

All verification is unauthenticated consistency checking, not evidence that the source
is trusted, the capture is complete, the device is healthy, or planned payloads are safe.

## Policy-driven baseline evaluation

`baseline.py` owns strict baseline policy, evaluator `baseline-policy-v1`, findings and
JSON/HTML bundles. Rules describe complete stream identity, decoded length, window counts
and optional consecutive-source-interval bounds. They are operator expectations, not an
automatically learned traffic model. Source mode must match the policy.

Evaluation reuses `scan_evidence` for schema/order/origin/channel validation and hashing
the exact parsed bytes, and the shared bounded profiler for global traffic statistics.
State retains one previous record per declared stream and one aggregate per finding kind/
stream, with exact occurrence count and first/last samples. Imported references preserve
source lines/channels; missing observations never invent frame references.
All records count toward budgets, even intentionally permitted unknown streams.

Timing uses decimal differences of recorded source timestamps and explicit inclusive
millisecond bounds. Regressions and insufficient pairs produce unevaluated timing,
not vulnerability/crash assertions or successful timing checks. Outcome distinguishes
deviations, no declared deviations and inconclusive timing; deviations take precedence.
No inference about source authenticity, equal capture windows or boundary silence is made.

The complete evaluation succeeds before allocating a result directory. Bundles include
the startup policy, evaluator output and standalone HTML; storage failure can leave an
incomplete bundle. Validation requires explicit canonical evidence and re-evaluates the
entire result, including references and source hash, rather than trusting saved findings.
External paths are not automatically followed. No adapter or campaign execution is involved.

## Guarded campaigns

`campaign_models.py` defines strict execution, health, authorization and journal schemas.
Planning and execution allowlists are independent. Hardware preflight requires confirmed
bench isolation, active authorization, an exact reviewed plan hash, hardware-source metadata,
explicit transport and acknowledgement that hardware remains unqualified. SocketCAN
additionally requires externally configured active mode. These attestations cannot prove
physical safety, source trust or authorization against a hostile operator.

`campaign.py` is the only CLI campaign send loop. It revalidates the plan before creating
artifacts or opening an adapter. It requires sufficient fresh baseline observations, then
reserves each exact next case through `TransmitGuard`. It flushes intent, rechecks health
and deadline, calls send once, logs acceptance, then enforces spacing from completion.
There are no catch-up bursts or retries; a pending intent blocks continuation.
All declared health message streams must remain available, including during post-observation.
Source identity or application-state correctness cannot be inferred from these frames.

The execution deadline includes connection/baseline time; preflight also budgets all plan
slots, baseline/post windows and send-timeout allowances. RX evidence has its own cap.
Blocked driver calls, controller retransmissions and queued frames are outside hard
software control. One synchronous receiver cannot provide an independent continuous
watchdog; an external physical stop is mandatory for real benches.

`campaign_transport.py` contains explicit simulation and active python-can backends.
Simulation emits unconditional synthetic periodic health messages; it is not a target
emulator. Active PCAN requests non-listen-only operation; passive PCAN initialization
is unchanged. SocketCAN never changes Linux interface configuration. Neither path resets
the bus, reconnects or automatically changes to simulation on error.

Campaign evidence is intentionally a separate versioned schema: pre-send intent is not
an observed CAN frame, and driver acceptance is not on-wire delivery. Unknown outcomes
are retained without replay. `campaign_validation.py` checks the attached plan, policy,
authorization/manifest, journal order/counts, spacing, baseline/completion windows, content
hash and HTML representation offline. It allows consistently recorded partial failed/
aborted/cancelled campaigns, but does not turn them into successful assessments.

## Continuous integration

`.github/workflows/ci.yml` defines Windows/Ubuntu tests for Python 3.11-3.14, a separate
lint/format/type job and wheel verification on both operating systems. Actions are
pinned to verified commits, repository permissions are read-only and checkout credentials
are not retained. Jobs use finite timeouts; newer runs cancel superseded work.
PR code receives no publishing secrets or write-token permissions. No hardware/network
interface configuration or active campaign is part of CI.

Tests install the project non-editably. `.github/scripts/verify_wheel.py` independently
installs the current wheel and dependencies into a temporary venv outside the checkout.
It clears inherited Python import overrides and verifies module origin under isolated
Python before exercising installed CLI simulation, baseline checks, planning and artifact
regeneration. Temporary environments and reports are cleaned up; no artifacts are uploaded.
The same standard-library verifier runs locally using the project venv's interpreter.

Local validation of a workflow is distinct from an actual hosted run. The matrix describes
intended coverage until GitHub executes it; neither hosted tests nor packaging smoke checks
qualify real adapter behavior or physical bus safety.

## Qualification still required

1. Verify PCAN/driver/runtime versions and silent behavior using independent equipment.
2. Observe known traffic, compare counts against an independent capture, and characterize
   sustained capture performance and upstream loss; application tests cannot prove it.
3. Check disconnect, wrong bitrate, cancellation and adapter shutdown on an isolated bench.
4. Validate SocketCAN on Linux, including externally verified listen-only behavior.
5. Record an adapter/OS/driver capability matrix; Windows simulation tests do not qualify Linux.
6. Independently observe a minimal approved active case, compare application intents against
   a second capture, verify guard stops and characterize frames remaining after cancellation.
   Never start with a mutation campaign to qualify a bench.

Current capability status:

| Backend | Software/fake-adapter tests | Physical qualification |
| --- | --- | --- |
| PCAN passive/active, Classic CAN | Implemented and tested with fakes | Not performed |
| SocketCAN passive/active, Classic CAN | Configuration gated; host setup external | Not performed |
| CAN FD hardware | Not enabled | Not performed |

## Subsequent implementation

1. Evaluate bounded BLF decoding before claiming BLF support.
2. Qualify the current passive workflow on PCAN, with independent capture and silent-mode checks.
3. Extend health monitoring with independently verified device-specific read-only oracles,
   without treating a timeout alone as a crash.
4. Evaluate approved bounded campaigns on a physically qualified isolated bench; add
   further case families only with explicit permissions and independently tested guards.
5. Qualify CAN FD timing configuration and supported adapters before enabling FD hardware.

CANopen, UDS, ISO-TP and J1939 are out of scope for the base platform. Hardware-in-the-loop
checks remain explicitly separate from simulated software verification. No physical
fault injection or cryptographic analysis is planned.
