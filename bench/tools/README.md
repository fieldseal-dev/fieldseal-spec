# bench/tools

What every family shares (`docs/30` §5.1, §7, §9). The orchestrator, the
summariser and the data set use the standard library only, so a harness in
any runtime can be driven from here; the calibration control needs
`argon2-cffi`, as the Python core's `[argon2]` extra installs it.

- **`orchestrate.py`**: runs a session from a plan a harness prints:
  `prepare` (untimed), a pause (`--settle`), the calibration control, *R*
  runs per configuration interleaved in the rows of a balanced Latin square,
  each a separate process with a timeout, then the control again and the
  git state read a second time. Records the machine's name (`--machine-name`)
  and a free-text `--note` (§7). Writes the results file after every step,
  with the reasons it is a draft as they stand.
- **`drafts.py`**: why a session is a draft, worked out from the results
  file alone (so an interrupted session is one): a smoke run, fewer than 5
  checked runs of a configuration, a failed run, an unfinished session, a
  control that did not run or drifted, `git_dirty` or a changed commit, a
  workstation or dedicated machine not on mains power, a dedicated machine
  with no spec under `bench/machines/`, a shared machine.
- **`summarise.py`**: the one summariser. Nearest-rank percentiles, the
  median included, reported only where the sample count reaches
  10 / (1 − *q*); spread as the range of per-run medians; tails pooled when
  no single run reaches them, and labelled so; a difference against the
  baseline claimed only when both sides have 5 checked runs and their ranges
  do not overlap (touching ranges overlap). Its table names the machine and
  the database. Refuses a results schema it does not know.
- **`calibrate.py`**: the Python runtime's control, the Argon2id primitive
  at the spec §7.3 minima and HMAC-SHA-512 over 64 bytes; a session whose end
  median moves more than 10% from its start is `drifted`.
- **`machine.py`**: the machine block (§4): CPU, cores, RAM, OS, power
  source, governor, virtualisation, the commit and `git_dirty` over the whole
  repository. The machine class is stated by whoever runs the session.
- **`corpus.py`**: the seeded data set and lookup terms (§3.2), defined in
  portable integer arithmetic with golden values for ports.
- **`schema.py`**: the plan and results schema versions.

Tests: `python -m pytest bench/tools -q` (CI runs them in the Django job).

## A harness's contract

A harness prints a plan (`fieldseal-bench-plan/1`, documented at the top of
`orchestrate.py`) and, for each invocation the plan names, one JSON object
on its last stdout line with at least `"checked"`. A timed run adds
`"unit": "ns"`, `"samples"` (or `"batch_means"` below `docs/30` §6's 10 µs
threshold), `"ops"` and `"elapsed_ns"`, and, where it applies,
`"candidates"`. It exits non-zero when its check failed, and then carries no
number.
