# bench/tools

What every family shares (`docs/30` §5.1, §7, §9). Stdlib only, so a
harness in any runtime can be driven from here.

- **`orchestrate.py`**: runs a session from a plan a harness prints:
  `prepare` (untimed), the calibration control, *R* runs per configuration
  interleaved in rotating rounds, each a separate process, then the control
  again. Writes the session's results file after every run and marks why it
  is a draft, if it is.
- **`summarise.py`**: the one summariser. Nearest-rank percentiles, reported
  only where the sample count reaches 10 / (1 − *q*); spread as the range of
  per-run medians; tails pooled when no single run reaches them, and labelled
  so; a difference against the baseline claimed only when the ranges do not
  overlap. Refuses a results schema it does not know.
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
