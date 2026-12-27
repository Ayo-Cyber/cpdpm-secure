# Third-machine rerun, 27 December 2026

Two full `make all` runs of commit 99f46aa, each from a clean copy, on a virtual machine with an Intel Xeon processor at 2.10 GHz, Linux and Python 3.13.18. Package versions are in `package-versions.txt`.

In both runs the committed `bench_pyperf.json` was moved out of the way before the benchmark step. In run 1 the remaining steps were then run one by one; run 2 was a single `make all`.

- The attack outcomes, leaked-key counts, containment counts, keyspace and diffusion results match the pinned results. Only timings and machine details differ.
- These files are a record. `paper/manuscript_numbers.py` does not read them.
