# AGENTS.md

This file provides guidance to coding agents working in this repository.

## What this is

`netflume` is a Python library that collects and parses NetFlow v5, NetFlow
v9 and IPFIX. It is a library, not an application: it decodes, tracks
templates, and surfaces what an exporter says about itself. It does not
render, aggregate, store or alert, and nothing in it prints.

## Data sensitivity: Level 2

This project handles records tied to a person or a device owner. Even where
they do not look sensitive, they may become sensitive when combined with
other data, so treat all of it as sensitive.

- Screenshots, sample output, logs, captures and fixtures taken from the
  author's own running of the software are personal data. Scrutinise every
  one before it is published anywhere: the repository, an issue, a pull
  request, a release, documentation, or a paste into another service.
- Prefer synthetic data in examples, tests and documentation. Use the address
  ranges and names reserved for documentation, not real ones.
- Screenshots added to the repository, debugging data the application
  collects, production user data and production infrastructure all need
  extra care on this project.
- Real data is shared only after a case by case check of exactly what will
  be shared, or through an established anonymisation process for that data
  source. Do not decide this alone: ask the author.
- Before adding code, assets or data that somebody else wrote, check that its
  licence allows the use and is compatible with this project's own licence.
  Keep the notices the licence requires, record the source and version, and
  add nothing whose licence or origin is unknown.

## Layout

```
netflume/      the package (parse, decoder, collector, flow, events,
               sampling, sequence, values, ie)
tests/         unittest suite, plus tests/packets.py which assembles
               synthetic datagrams byte by byte
tools/fuzz.py  adversarial check that Decoder.decode never raises
tools/bench.py throughput of the parse path, for judging a change
.github/       CI, fuzz, bench and release workflows
```

`README.md` is the API reference and it is long; it documents the public
surface, the counters, the ceilings and the roadmap. Read the relevant
section of it before changing behaviour, and keep it in step when the
public surface moves.

## Checks

All four run from the repository root and need no fixture or service.

```bash
python -m unittest discover      # 363 tests, about a second
python -m ruff check .
python -m mypy netflume
python tools/fuzz.py --seconds 60
```

Only ruff and mypy are external tools, and they are development tools,
never runtime dependencies. Install them with the pinned set CI uses:

```bash
pip install --require-hashes -r .github/requirements/lint.txt
```

Both files under `.github/requirements/` pin every tool, and every tool of
a tool, by version and by hash. `--require-hashes` is what makes a
mismatch fail instead of warn, and it is also why a file lists more names
than you asked for: pip refuses the whole set if anything it needs is
missing a hash. Regenerate the files rather than editing them by hand, and
let the Dependabot pip entry move the versions.

CI also builds and checks the distributions, which needs two more tools
that are not present by default. To reproduce that job locally:

```bash
pip install --require-hashes -r .github/requirements/build.txt
python -m build
twine check dist/*
```

Narrowing the suite works at every level:

```bash
python -m unittest tests.test_parse
python -m unittest tests.test_values.AddressKind
python -m unittest tests.test_parse.ParseV5.test_header_fields
python -m unittest discover -v
```

The fuzzer defaults to ten seconds and a random seed, prints the seed it
chose, and reproduces a reported failure with `--seed N`. It exits
non-zero and prints a hex reproducer if a datagram makes `decode` raise.

`tools/bench.py` is not a check and never fails a build. It measures the
parse path so that a performance claim becomes a number:

```bash
python tools/bench.py                       # every case
python tools/bench.py --save bench.json     # write a baseline
python tools/bench.py --baseline bench.json # print the delta
```

Treat a single run as approximate. Run to run spread on a normal desktop
is several percent either way, which is why the numbers are a median and
why the bench workflow is deliberately outside the gate: a threshold on a
figure that moves that much becomes a check people learn to click past.
Compare against a baseline taken on the same machine and interpreter, and
the harness says so when the one you passed was not.

The workflow compares against `tools/bench-baseline.json` when that file
exists, and says it has nothing to compare against when it does not. The
baseline is taken on a runner rather than on anybody's desk, which is the
only way the workflow's percentages mean anything: the first Bench run on
`main` produces it, and committing the `bench-result` artifact of that run
under that name starts the series. Replace it the same way when the
numbers should move, and say in the pull request why they moved.

## Constraints that must not be broken

**Zero dependencies.** `pyproject.toml` declares `dependencies = []` and
that is a design decision, not an accident: the package has to be
droppable onto a router, a jump host or a bare container, and it must
never be the reason a security update is blocked. The tests are standard
library only for the same reason. Do not add a runtime or test
dependency; solve it with the standard library or leave it out.

**Python 3.11 is the floor.** `requires-python = ">=3.11"` and ruff
targets `py311`. So `X | None` and builtin generics such as `list[int]`
are the house style in annotations, not `typing.Optional` and
`typing.List`, and anything the standard library gained up to 3.11 is
available. The ruff lint selection is `E, F, W, I, B, UP`: the pyupgrade
rules are on, and they are what keeps the modern spelling from drifting
back.

**`Decoder.decode` never raises.** Whatever arrives on the socket was
chosen by whoever can reach it, and a decoder that dies on one bad packet
is useless on a real network. A datagram that will not parse is counted
and queued as a `DecodeError` event instead. `tools/fuzz.py` exists to
attack that promise, so run it after touching anything in the parse path.

**Nothing prints.** Diagnostics are event objects from `take_events()`,
and are also written to the `netflume` logger, which carries only a
`NullHandler`. Never add a `print`, and never configure a real handler
inside the package.

**Every table keyed by an exporter has a ceiling.** A UDP source address
is whatever the sender typed, so an unbounded table keyed by one is a
memory leak anybody able to reach the socket can pull on. Templates,
sequence streams, sampling streams, pending events and the service-name
cache each have a documented limit and an eviction rule. A new
per-exporter table needs the same treatment.

## Architecture

Two layers, and either works without the other.

**Parsing** (`parse.py`, with `ie.py` and `values.py`) turns bytes into
dicts. No socket, no threads, no clock the caller cannot control. The
entry points are `parse_v5`, `parse_v9_or_ipfix` and the
version-dispatching `parse_message`, and all three return
`(header, flow_records, option_records)`. Option records stay separate
from flows because they describe the exporter rather than traffic, and
mixed in they would inflate every count downstream.

**Collection** (`collector.py` over `decoder.py`) binds a UDP socket and
hands back what arrives. `Decoder` is the parsing layer with the state
that has to outlive a single datagram attached to it: the template store,
the sequence watch and the sampling watch. `Collector` adds the socket
and three ways to read it, an iterator of `(record, header)` pairs, an
iterator of typed `Flow` objects, and a `poll` for a caller who owns the
event loop.

Points that are easy to get wrong and are settled deliberately:

- Templates are keyed by `(exporter address, observation domain,
  template ID)`. Different exporters reuse the same IDs for different
  layouts, so all three parts are needed.
- `__iter__` yields `(record, header)` rather than a bare record because
  a v5 or v9 record cannot be timestamped without its header.
- `Flow` is an opt-in typed view over the dict, not a replacement for it.
  The dict is lossless and costs nothing when an exporter sends a field
  nobody anticipated. What `Flow` is really for is resolving the field
  aliases that differ between exporters, in one place instead of at every
  call site.
- An element the `ie.py` table does not know is still decoded and still
  delivered, under `ie<id>` or `e<pen>.<id>`. An unrecognised field is
  never a lost field.
- A truncated template is refused rather than stored short. Storing it
  short would cut every later record for that ID into one real flow plus
  fabricated ones, which reach the caller looking like genuine traffic.
- A v9 or IPFIX record is decoded one of two ways. `compile_template`
  turns an all-fixed-length template into one `struct.Struct` when it is
  learned, and `parse_data_record` walks everything else a field at a
  time. They must return identical output, so a change to how a value
  decodes goes into both. `tests/test_compiled.py` runs both over the same
  corpus and fails on any difference; `TemplateStore._compile = False` is
  the switch it uses, and exists for nothing else.

`tests/test_hardening.py` is the home for the failure class the fuzzer
cannot see: input that decodes without raising and returns something
untrue. New bounds checks and normalisations belong there.

## CI and branch rules

`gate` is the single check the ruleset on `main` requires. It depends on
the lint, test and build jobs and runs `if: always()`, so an upstream
failure surfaces there rather than leaving the gate skipped and the
requirement satisfied by default. Do not require the matrix jobs
individually; renaming one would quietly stop protecting anything.

CI runs on pull requests, on pushes to `main`, and on demand. Changes
reach `main` through a pull request, so a dispatched run is a convenience
and never the gate: its checks attach to the commit but do not enter the
pull request's status rollup, and the rollup is what the ruleset
evaluates.

The test matrix is Python 3.11 through 3.14 on Ubuntu and Windows, with
no exclusions. It carried one for a while, the 3.9 on Windows cell,
because fetching that interpreter cost more than the suite it ran, and
raising the floor removed the reason for it. Fuzzing and benchmarking both run
after a merge and on demand, and deliberately not as part of the gate.
Fuzzing is exploratory, and a required check that fails for a novel reason
is one people learn to click past. The bench is the same argument arriving
by a different road: shared runners move throughput by several percent
between runs, so a threshold on it would become that check within a month.
Both report. Neither blocks.

Releases are tag driven. The workflow refuses to publish unless the tag,
the version in `pyproject.toml` and `netflume.__version__` all agree, so
a version bump touches both files.

Tag the merge commit on `main`, after the pull request has landed, and not
the branch it came from. A squash merge replaces a branch's commits with
one of its own, so a tag left behind on the branch names a commit that
never reaches `main`: `git describe` on `main` then answers with the
release before it, and the history reads as though the release never
happened. `v0.2.0` was tagged that way and is why this rule is written
down. Its tag, its GitHub release and its files on PyPI have all been
deleted since, so 0.2.0 survives only as a changelog entry, and that
entry is deliberately not a link because there is no longer anywhere
for it to point. What it published was the tree of `20058ce` without
the PyPI badge line in the README.

## Writing conventions

- Python lines wrap at 88 columns, which is the ruff setting.
- Markdown prose wraps at 80 columns. Tables, links and literal commands
  may run over.
- Never write an em dash, and never write two hyphens in a row as a
  stand-in for one. Use a comma, a colon, a semicolon, brackets, or two
  sentences. An en dash is discouraged for the same reason. Hyphens
  inside words are ordinary spelling and are fine, and a long
  command-line option keeps the two hyphens the tool spells it with.
- Comments here explain why a choice was made, especially where the
  obvious alternative is wrong. Match that. A comment restating what the
  line does is not wanted.
- Commit subjects are short, with no body.
