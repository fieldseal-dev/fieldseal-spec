"""The two document versions bench/tools reads and writes (docs/30 §7).

The results schema is versioned from its first commit, and the summariser
refuses a version it does not know: a results file it misreads would print
numbers nobody measured.
"""

PLAN_SCHEMA = "fieldseal-bench-plan/1"
RESULTS_SCHEMA = "fieldseal-bench/1"
