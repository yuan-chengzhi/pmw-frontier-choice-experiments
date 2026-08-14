# Per-life Lean workspace

This directory is initially empty of mathematical commitments. Research lives
may create target-specific Lean modules here when formalization is useful. The
project uses the pinned local Mathlib checkout and does not encode a preferred
problem or proof route.

The sandbox also puts a read-only, campaign-pinned Python compute kit on
`PATH`/`PYTHONPATH`. `python3` has NetworkX, SymPy and python-sat (Glucose4),
with mpmath and six as pinned dependencies. Store every script, generated
instance, certificate and log in this workspace; the shared kit cannot be
modified and its output is not itself a target-verifier receipt.
