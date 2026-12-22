# CAN Security Platform

Portable raw CAN observation and bounded assessment for authorized, isolated benches.
Current version: **0.5.0**.

Hardware campaigns can transmit explicitly approved Classic CAN cases. There is no
unbounded/random traffic mode, protocol-specific discovery, automatic recovery or device reset.
It is not safety-certified and is not suitable for operational/safety-critical networks.

Implemented workflows:

- Bounded passive observation with explicit simulation or hardware mode.
- Strict offline PCAN TRC, Vector ASC and candump text imports with source snapshots.
- Offline traffic profiling and descriptive baseline comparison.
- Policy-driven baseline length/count/timing checks with evidence-referenced findings.
- Deterministic, allowlisted Classic CAN case planning with complete previews.
- Offline artifact consistency checks, including recomputed profiles and source hashes.
- Guarded campaign execution: baseline, paced cases, post-observation, aborts and wire-intent evidence.

## Platform approach

- Python 3.11+ with a project-local `.venv`; Python 3.12 is the initial tested interpreter.
- `python-can` provides portable backends, rather than coupling the project to a direct
  PCAN-Basic API. PEAK PCAN is the first hardware target; SocketCAN is the Linux option.
- PCAN requires the vendor driver and matching PCAN-Basic runtime, separately installed
  for the host OS and Python architecture. They are not installed by pip.
- SocketCAN requires an externally configured Linux CAN network interface.
- Neither hardware backend has been qualified on a physical bench yet. Other python-can
  interfaces are deliberately rejected until their passive-mode behavior is integrated.
- Passive observation exposes no send API. Campaign execution uses a separate active
  adapter behind a central transmit guard. Neither is an OS-level security boundary.
- A controller may ACK traffic even if the application never calls send. PCAN requests
  `listen_only=True` during initialization; independently verify silent operation.
  SocketCAN listen-only and bitrate must be configured outside this application.
  Do not attach to an operational bus to find out whether silent mode works.

## Windows quick start

From the project directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\can-base-sec.exe --help
.\.venv\Scripts\can-base-sec.exe inspect-config --config .\config\simulation.yaml
.\.venv\Scripts\can-base-sec.exe observe --mode simulation --config .\config\simulation.yaml
```

Activation is optional: `.\.venv\Scripts\Activate.ps1`. Explicit interpreter paths
avoid PowerShell execution-policy changes and accidental use of global packages.
On other operating systems, create a local environment with `python3 -m venv .venv`,
then use its interpreter/console script in place of the Windows executables below.

Simulation is explicit, never a fallback for failed hardware. It produces deterministic
Classic CAN payloads and synthetic timestamps without opening any adapter. It runs as
fast as processing allows; its seed reproduces frames, not receipt clocks or run IDs.

## Passive PCAN capture

Review the example bitrate/channel against your isolated bench first. The example
values are not discovered settings and are not an authorization to use them.

```powershell
.\.venv\Scripts\can-base-sec.exe inspect-config --config .\config\pcan.example.yaml
.\.venv\Scripts\can-base-sec.exe observe --mode hardware `
  --config .\config\pcan.example.yaml --acknowledge-hardware-risk
```

The acknowledgement attests authorization, bench isolation and independent listen-only
verification. The software cannot establish physical isolation or prove no ACK/error bits
are emitted. Opening/configuring a controller can itself affect a bus.
No automatic bitrate detection, reconnect or bus-off reset is performed.
Only the backend's supported preset PCAN bitrates are accepted; unsupported values
are rejected rather than letting the driver silently substitute a different bitrate.

On Linux, use the SocketCAN example after externally configuring and verifying the
controller's bitrate and listen-only mode. Hardware observation also requires
`--confirm-external-listen-only`. The tool does not alter network interface settings
or request elevated privileges.

## Evidence and offline analysis

Every capture creates a unique directory under `reports` (or `--output`) containing:

- `run.json`: startup manifest with mode, configuration and software version.
- `evidence.jsonl`: versioned, sequential frame records with simulation/hardware origin,
  driver timestamps, host monotonic receipt timestamps and RX/TX-echo flags.
- `summary.json`: final status, stop reason, limitations, stream statistics and evidence hash.
- `report.html`: standalone, escaped HTML representation.

Evidence is flushed after each record. Ctrl+C retains partial observations and attempts
transport shutdown. Abrupt termination or storage failure may leave only partial files;
absence of a final summary must not be interpreted as success. Driver calls can delay
cancellation; disk flushing is not a guarantee against power loss.

Replace the example paths below with the directory printed by your run:

```powershell
.\.venv\Scripts\can-base-sec.exe analyze --input .\reports\RUN_ID\evidence.jsonl
.\.venv\Scripts\can-base-sec.exe compare `
  --baseline .\reports\BASELINE_ID\summary.json `
  --candidate .\reports\CANDIDATE_ID\summary.json `
  --output .\reports\comparison.json
```

`analyze` reads this project's JSONL schema. Use `import-capture` below for external text.
JSONL scans validate records, contiguous sequences, consistent schema/origin and either
nondecreasing native receipt clocks (schema 1), or a single source channel and increasing
source-line numbers (schema 2). They do not prove completeness, authenticity or consistency
with another summary. Input evidence is referenced, not copied.
Source files should remain unchanged during analysis.
Offline scans calculate the hash from the same raw bytes they parse, not a separate
later file read. This is not an atomic filesystem snapshot.

Comparison requires completed, nonempty profiles with matching origins. It lists new/
unobserved streams, length-set differences and mean interval deviations (default relative
tolerance 0.25, configurable with `--timing-tolerance`). A zero baseline interval flags
any positive change. Timing comparisons are skipped for streams with regressing driver
timestamps. No difference is automatically classified as a vulnerability.
Existing output files are never overwritten.

## Import existing captures

Importing opens no adapter and never transmits. Both format and source-origin assertion
are required; `--source-mode hardware` is an operator claim, not verified provenance.

```powershell
.\.venv\Scripts\can-base-sec.exe import-capture `
  --input .\captures\bench.trc --format trc --source-mode hardware `
  --output .\reports\imports

.\.venv\Scripts\can-base-sec.exe validate-artifacts `
  --artifact-dir .\reports\imports\IMPORT_ID --source .\captures\bench.trc

.\.venv\Scripts\can-base-sec.exe analyze `
  --input .\reports\imports\IMPORT_ID\evidence.jsonl
```

Each import contains `run.json`, the raw-byte `source.capture` snapshot, `import.json`,
normalized `evidence.jsonl`, and the usual JSON/HTML reports. `import.json` records
parser version, size/hash, copy/decoder completion, limits, channel counts and exclusions.
Schema-2 evidence preserves original line/channel and raw DLC where available.
Decoded DLC remains a byte count. Host receipt clocks are absent, never synthesized.

Supported **strict text subsets**, not permissive readers for every vendor dialect:

| Format | Supported subset |
| --- | --- |
| `trc` | PCAN 1.1/1.3 and 2.0/2.1 with explicit version/start headers; strict 2.x columns; Classic, RTR, FD/BRS/ESI records |
| `asc` | Explicit hex/decimal base and absolute/relative timestamp header; Classic, RTR, bare error and Vector-style CAN FD records; at most one complete trigger block |
| `candump` | Timestamped `ID#data`, RTR, error and `ID##flags...` FD records; optional RX/TX marker; three/eight-digit standard/extended IDs |

Known metadata/comments are counted, but unknown events, malformed payloads, unsupported
flags/headers and truncated trigger blocks fail explicitly, even on excluded channels.
**BLF, compressed files, TRC 1.0 and arbitrary vendor extensions are not supported.**
UTF-8/BOM is the default; explicitly use `--encoding cp1252` for legacy text.

Without `--channel`, a second source channel fails rather than mixing its identifiers
with another bus. Use the channel token as recorded: typically `1` for ASC/TRC and
`can0` for candump. Explicit selection counts excluded frames and still validates them.
Relative ASC deltas accumulate across all channels before filtering. Candump timestamps
remain numeric seconds; ASC numeric offsets remain offsets; TRC milliseconds become
seconds. Date/timezone headers are copied, not used to invent wall-clock timestamps.
Clock regressions remain visible to the profiler.

Defaults bound source size to 64 MiB, lines/source frames to 1,000,000, line size to
4,096 bytes, channels to 64 and streams to 4,096. See `import-capture --help` for finite
overrides. Budgets include excluded frames and metadata lines where applicable.
Exceeded budgets fail; no silent truncation/sampling or partial-data success.
Empty selected captures fail. Cancelled/failed imports retain available partial artifacts.

Artifact validation re-decodes complete imports and compares canonical records, profile,
counts and provenance. Failed/cancelled bundles are checked only through their retained
normalized prefix; validation does not assert that the entire source decoded.
The copied-source hash covers copied bytes, which may be partial when `source_complete`
is false. The original basename is display-only, never an automatically followed path.
Without `--source`, validation checks the local snapshot only and reports original-source
verification as `not_checked`. With it, the full original must match a complete snapshot.
Keep source files unchanged during import/verification; hashing is not authentication.

Imported evidence works with analysis, comparison and allowlisted planning. Imported
CAN FD does **not** enable FD hardware or FD campaigns; planning still selects Classic
CAN RX data only. Review source trust and all hardware gates independently.

## Policy-driven baseline checks

`compare` describes differences between two summaries. `check-baseline` instead scans
canonical JSONL against explicit operator-supplied expectations; it does not learn
rules automatically or treat unusual traffic as a security finding.
The supplied policy describes all three simulator streams, not a physical device.
Use it with at least six simulated frames. For external captures, import first.

```powershell
.\.venv\Scripts\can-base-sec.exe check-baseline `
  --input .\reports\RUN_ID\evidence.jsonl `
  --profile .\config\baseline.example.yaml --output .\reports\baseline-checks

.\.venv\Scripts\can-base-sec.exe validate-artifacts `
  --artifact-dir .\reports\baseline-checks\CHECK_ID `
  --evidence .\reports\RUN_ID\evidence.jsonl
```

Each unique bundle contains `run.json`, `baseline.json` and escaped, standalone
`report.html`. JSON includes the exact policy, evaluator version, source hash/origin,
source schema/channel, traffic profile, every rule's observed count/timing coverage,
and deterministically ordered, aggregated findings.
Findings retain total occurrences and first/last samples: canonical sequence, original
import line/channel where present, observed value and the preceding record for intervals.
Missing-stream findings have no fabricated evidence reference.
Count violations are one finding occurrence per stream/window, not one per missing/excess
frame; length/interval/unexpected-stream occurrences count individual observed events.
This is bounded aggregation, not silent truncation of occurrence counts.

### Baseline policy

- Require `evidence_mode: simulation|hardware`; a mismatched source fails explicitly.
- Declare up to 64 unique stream rules with `arbitration_id`, `is_extended_id` and
  `allowed_lengths`. Optional `is_fd`, `kind: data|remote|error` and `is_rx` distinguish
  FD, remote/error and TX-echo streams; they are not merged with ordinary RX data.
- Lengths are decoded DLC bytes (requested DLC for RTR), not encoded wire DLC.
  FD accepts only representable decoded lengths and remains offline-only.
- `min_count` defaults to 1; optional `max_count` sets a window-level upper bound.
  Set `min_count: 0` for optional presence. Counts apply to supplied evidence, not an
  inferred observation duration or physical node population.
- Optional `min_interval_ms`/`max_interval_ms` bound each consecutive matching-stream
  source-timestamp interval, not mean timing or adjacent unrelated records.
  Boundaries are inclusive and fractional milliseconds are supported.
  Comparisons use decimal representations of recorded timestamps, without an implicit
  tolerance. Choose explicit bounds appropriate to source precision and bench variability.
- Unknown streams are reported by default; `unexpected_streams: allow` intentionally
  permits them but still parses/profiles them and applies all input/stream budgets.
- Defaults permit 1,000,000 input frames and 4,096 observed streams; overrides remain
  finite. Exceeded limits, empty/malformed evidence, inconsistent source provenance and
  impossible policy budgets fail, never produce passing partial checks.

For timing-configured rules, clock regressions are `not_evaluated` findings, not device failures.
Negative intervals are skipped; the next pair starts at the regressed timestamp.
Zero/one matching record cannot evaluate timing, even if a rule permits zero occurrences.
Leading/trailing silence is not inferred, and receipt clocks are never substituted.
Samples express intervals as decimal millisecond strings to preserve recorded decimal
differences; count/length samples are integers.

Execution `status: completed` means the offline scan finished. Its separate assessment is:

- `no_policy_deviations` (exit **0**): no declared policy deviation or unevaluated timing.
  **Not a security pass, conformance claim or device-health verdict.**
- `policy_deviations` (exit **4**): at least one observed policy deviation; this takes
  precedence over any additional unevaluated timing.
- `inconclusive` (exit **5**): no observed policy deviation, but configured timing could
  not be fully evaluated.

Evidence remains external; only its basename is stored for display. Validation requires
explicit `--evidence`, checks its full byte hash, re-evaluates the complete policy and
compares findings, references, coverage, profile, manifest and HTML. Artifact validity
does not turn a deviation/inconclusive assessment into success. Coordinated modifications
can still pass unauthenticated consistency checks.
Parse/validation failure or cancellation during evaluation creates no result directory.
Storage failure during final writing may leave incomplete artifacts, never a valid result.

## Deterministic offline test planning

Planning does **not** open a CAN interface or execute any case. The supplied planning
profile matches the simulator's `0x100` and `0x200` standard identifiers; these are
examples, not approved identifiers for a real device.

```powershell
.\.venv\Scripts\can-base-sec.exe plan `
  --input .\reports\RUN_ID\evidence.jsonl `
  --profile .\config\planning.example.yaml --output .\reports\plans

.\.venv\Scripts\can-base-sec.exe preview-plan `
  --plan .\reports\plans\PLAN_ID\plan.json
```

Each plan directory contains:

- `plan.json`: source hash/origin, policy, selected source templates, every case,
  explicit omissions, intended scheduling slots and a canonical content ID.
- `preview.jsonl`: every case in order, labeled `offline_plan` with the source mode.
- `preview.html`: full case table, policy, templates and omissions.

The preview command validates the content ID and regenerates the policy-derived cases
before printing the entire plan as JSON. It never silently truncates the preview.
The same evidence bytes, profile and software/generator version produce identical plan
artifacts, regardless of input path or output directory. Directory names are unique.

### Planning policy and generation

- Require an explicit target ID, standard/extended format and allowed byte lengths.
  At most 64 targets; no automatically discovered transmit allowlist.
- Select the first eligible Classic CAN **RX data** frame for each target whose length
  is permitted. Exclude CAN FD, remote/error frames and TX echoes.
- Strategies: original replay case, all-zero/all-one patterns, one seeded bit flip per
  payload byte, and permitted minimum/maximum length boundaries.
- The seed selects deterministic bit-position rotation modulo eight; this is not a
  random or exhaustive fuzzer. Pattern cases can equal an existing payload.
- Preserve target identity/format, and generate only controller-valid lengths within
  the allowlist. "Length boundary" does not mean malformed wire-level CAN.
- Require every target to have a permitted template and validate the entire source,
  even after templates have been found.
- Reject plans exceeding case, source-frame or duration budgets. No silent sampling,
  budget expansion or partial case-list success.
- Record inapplicable strategies explicitly, for example bit flips of an empty payload
  or length variation when only the original length is allowed. No applicable cases
  is an error, not an empty success.

`interval_ms` defines equal intended slots; `planned_duration_ms` includes one slot
per case, including the final slot. These are offline arithmetic budgets, not a
hardware-enforced rate, bus-utilization measurement or real-time scheduling guarantee.
A case plan is neither authorization nor evidence that its payloads are safe for a device.

## Guarded campaign execution

Start with simulation. This example uses the previously generated plan and the
independent execution policy supplied for the simulator:

```powershell
.\.venv\Scripts\can-base-sec.exe execute --mode simulation `
  --plan .\reports\plans\PLAN_ID\plan.json `
  --profile .\config\execution.simulation.yaml --output .\reports\campaigns
```

Simulation opens no adapter and provides unconditional periodic synthetic health frames.
It exercises scheduling/evidence/guards, not real device responses, arbitration, target
robustness or attack effects. Unlike offline capture simulation, it is wall-clock paced.

The execution profile is separate from the planning profile:

- Every case must match its exact plan entry and an independent ID/format/length allowlist.
- All declared health IDs must appear enough times during the baseline, and remain fresh.
  Health counts include only Classic CAN RX data, not remote/error frames or TX echoes.
- The entire plan must fit finite frame, duration and minimum-interval budgets.
  Preflight includes baseline, post-observation, all planned slots and send-timeout allowances.
- Execution uses a monotonic scheduling deadline, including connection/baseline time.
  No new driver call is scheduled after a detected guard violation.
- Spacing starts at the previous driver's completed, logged acceptance. Delayed cases
  never cause a catch-up burst; no automatic send retries, reconnect or continuation.
- CAN error frames, RX evidence exhaustion, message silence or exhausted duration stop
  further sends. Driver, storage and shutdown failures are explicit errors.
- Post-observation covers at least one configured silence timeout. Losing health traffic
  can abort after all cases were accepted; sending all cases alone is not completion.

Health checks measure **message availability**, not device identity, application state,
safe behavior or processing of test frames. Configure independently understood periodic
health signals; unrelated or spoofed traffic may satisfy them. A silence guard stop is
not classified as a crash.

### Hardware execution gates

**No physical qualification has been performed.** Independently qualify the adapter,
OS, driver and isolated bench before considering active use. Both hardware backends are
experimental; selecting one does not establish safety. Use a dedicated adapter/bench,
exclude operational equipment, coordinate other software/users, and provide an independent
physical stop. Changing a PCAN channel to active mode can affect shared controller state.

Hardware execution requires all of:

1. A reviewed plan derived from evidence labeled `hardware`, not the supplied simulator.
2. A separate execution profile with confirmed transport, transmit allowlist and periodic
   health IDs. The supplied simulation profile deliberately has no hardware transport.
3. `--authorize-active` and `--confirm-isolated-bench`.
4. `--acknowledge-unqualified-hardware`, explicitly accepting the remaining qualification gap.
5. `--approve-plan` followed by the exact reviewed plan content hash.
6. For SocketCAN, `--confirm-external-active` after externally configuring bitrate and
   active mode on Linux. The tool does not alter network interface settings.

PCAN active mode explicitly requests `listen_only=False`; passive `observe` still requests
`listen_only=True`. Runtime authorization is operator attestation, not a physical interlock
or authenticity proof. A hardware origin label/hash can be forged; establish source trust
independently. No example configuration authorizes testing an actual device.

### Campaign evidence and outcomes

Each unique campaign directory contains `run.json`, `executed-plan.json`,
`campaign.events.jsonl`, `campaign.json` and `report.html`.

The versioned journal records phases, RX, flushed pre-send intent, logged driver acceptance
and stop/error events. Campaign journals are a distinct schema from passive JSONL capture;
do not pass them to `analyze` or `plan`. A driver acceptance does **not** prove wire delivery,
ACK, application response or target processing.

An unconfirmed intent is reported as an uncertain case, including cancellation or a
failure after intent logging but before driver entry. It is never automatically retried.
Evidence logging must succeed before a send; storage failure can leave an inconsistent
partial bundle, which validation rejects. Absence of final `campaign.json` is not success.
Ctrl+C stops scheduling and attempts shutdown while preserving partial observations.

Driver calls can exceed their requested timeouts. Neither cancellation nor a duration
budget can recall queued frames, prevent controller-level automatic retransmission, bound
physical wire traffic exactly, or substitute for an independent emergency stop. The
single synchronous receive path is not a continuous independent hardware watchdog.

## Validate saved artifacts

```powershell
.\.venv\Scripts\can-base-sec.exe validate-artifacts `
  --artifact-dir .\reports\RUN_ID

.\.venv\Scripts\can-base-sec.exe validate-artifacts `
  --artifact-dir .\reports\ANALYSIS_ID `
  --evidence .\reports\RUN_ID\evidence.jsonl

.\.venv\Scripts\can-base-sec.exe validate-artifacts `
  --artifact-dir .\reports\plans\PLAN_ID `
  --evidence .\reports\RUN_ID\evidence.jsonl `
  --output .\reports\plan-validation.json
```

Capture checks cover the startup/summary agreement, evidence hash/schema/sequence/origin,
recomputed profile, frame budget, completion reason and HTML representation. Failed or
cancelled captures can have valid artifacts: their execution status is printed separately.
For failed captures, the reported profiled prefix is checked and any unprofiled trailing
records are counted explicitly. This does not turn partial data into a complete capture.

An analysis references external evidence. Validation **requires** an explicit `--evidence`
path and does not follow a path supplied by a report. A copied evidence file is acceptable
if its bytes match. Capture artifacts must reference local `evidence.jsonl`; references
escaping the artifact directory are rejected.

Plan validation checks internal generation, policy budgets, content ID and both full
previews. With `--evidence`, it additionally regenerates the plan from the explicitly
supplied source bytes. Without it, provenance is reported as `not_checked`, not verified.

Use `validate-artifacts --artifact-dir` on a campaign directory without `--evidence`.
It checks the attached plan, execution policy/authorization snapshot, startup manifest,
event hash/sequence/mode/phases, exact case order, attempt/acceptance counts, uncertain
cases, observed baseline, pacing, completion windows and HTML consistency. This does
not verify actual driver behavior, physical traffic, source authenticity, or the absence
of dropped/delayed events. Failed/cancelled campaigns may have consistent artifacts.

Validation does not modify inputs. Optional result files must not already exist. These
are consistency checks, **not signatures, authenticity checks, a capture-completeness
guarantee, security verdicts or hardware qualification**. Coordinated modification of
artifacts can pass internal checks; establish source trust independently.

## Interpretation and limits

- Streams distinguish standard/extended ID, Classic/FD, data/remote/error and direction.
  CAN IDs are message labels, not authenticated device addresses.
- Payload changes and inter-arrival min/max/mean are descriptive only. No expected
  application semantics, device-health oracle or statistical anomaly model is assumed.
- Negative timestamp intervals are counted and excluded from interval statistics.
- No response does not imply a crash; observed traffic does not establish target health.
- Driver loss counts are currently unavailable; no lossless-capture claim is made.
  There is no application queue, but slow disk/analysis can cause upstream drops.
- Stream count is bounded; exceeding it fails explicitly and retains partial evidence.
- Capture is bounded by duration and frame count. Time limits govern receive scheduling,
  not a hard real-time deadline for driver operations, shutdown or report generation.
- No bus-utilization percentage or physical arbitration/error-confinement measurements.
- Classic CAN hardware observation and bounded campaigns only. The model accepts valid CAN FD records
  for offline analysis; FD transport qualification and fault injection are not implemented.
- Normal controllers cannot generate arbitrary wire-level CRC/stuffing/ACK faults.
- SHA-256 records content integrity only; it is not an authenticity or security proof.
- Evidence can contain sensitive device data. Reports are ignored by Git; handle them
  under your organization's data-retention and access rules.

Exit codes: `0` completed or artifact checks passed (not a security pass),
`1` validation/execution failure,
`2` command-line syntax error, `3` campaign guard abort,
`4` baseline policy deviations, `5` baseline inconclusive, `130` cancelled.
Empty captures are completed observations
with zero frames, not evidence that a target is absent.

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy src .github\scripts\verify_wheel.py
```

Tests use simulation and fake adapters only; they never connect to hardware.
The test suite blocks unmocked `can.Bus` construction globally.

### Continuous integration and wheel verification

GitHub Actions runs on pushes to `main`, pull requests and manual dispatch:

- Tests on Ubuntu 24.04 and Windows with Python 3.11, 3.12, 3.13 and 3.14.
- Ruff lint/format checks and strict mypy, including the packaging verifier.
- Wheel builds on both operating systems. Each installs into a fresh temporary venv
  and runs outside the checkout: isolated import/version verification, both CLI entry
  points, exactly 1,000 simulated frames, baseline checks, planning and artifact validation.
- Read-only repository permissions, commit-pinned actions, no retained checkout
  credentials, finite job timeouts and cancellation of superseded runs.

The test matrix installs the built project normally, not editable, so missing packaged
modules cannot be hidden by a source checkout. The wheel verifier removes inherited
Python import paths and checks that the imported module lives inside its clean venv.
No CAN adapters, user-supplied secrets, package publishing or report uploads are involved.
Temporary wheel-verification environments and synthetic reports are removed on exit.

Run the same packaging check locally after building the current version:

```powershell
.\.venv\Scripts\python.exe -m pip wheel . --no-deps --wheel-dir .\dist
.\.venv\Scripts\python.exe .\.github\scripts\verify_wheel.py
```

The verifier requires exactly one wheel matching the version in `pyproject.toml`.
Other archived versions in the wheel directory are ignored. It installs the wheel's
declared dependencies and therefore may require network access.
Workflow configuration/local Windows checks are not proof that the hosted Linux or
other Python jobs passed: inspect the actual GitHub Actions run after pushing.
CI does not qualify real PCAN/SocketCAN hardware or establish lossless capture.

No license has been selected yet; choose one before redistribution.
See [architecture and next milestones](docs/ARCHITECTURE.md).
