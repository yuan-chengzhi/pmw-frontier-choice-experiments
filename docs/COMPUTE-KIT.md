# Pinned neutral mathematics compute kit

The campaign supplies one host-specific, route-neutral Python kit to every
research life. It closes a basic apparatus gap: an agent can use exact graph
algorithms, symbolic algebra, and a native SAT solver immediately without
spending research time installing packages or depending on mutable global
Python state.

## Frozen contents

| Distribution | Version | Mathematical role | License recorded by package |
|---|---:|---|---|
| NetworkX | 3.6.1 | graph construction, invariants, traversal and isomorphism utilities | BSD-3-Clause |
| SymPy | 1.14.0 | exact symbolic algebra, polynomials, combinatorics and integer arithmetic | BSD-3-Clause |
| mpmath | 1.3.0 | SymPy's arbitrary-precision numerical dependency | BSD-3-Clause |
| python-sat | 1.8.dev24 | CNF construction and native SAT solvers, including Glucose4 | MIT |
| six | 1.17.0 | python-sat runtime dependency | MIT |

`compute-kit/manifest.json` records the exact CPython executable/hash, host ABI,
wheel filename, bytes, SHA-256, PyPI file URL, project source page, version and
license expression plus the path/hash of its distributed license text.
`compute-kit/requirements.lock` provides the corresponding human- and
pip-readable wheel hash lock. License texts remain inside each wheel-derived
`.dist-info` directory.

Sage, NumPy, SciPy, a CAS server, and an external SAT/DRAT checker are **not**
silently implied by this kit. An agent may create further target-local code in
its workspace, but absent software must not be reported as part of the frozen
apparatus.

## Build and verification

The runtime is generated under the campaign root, never installed globally:

```bash
python3 scripts/build_compute_kit.py          # downloads only missing pinned wheels
python3 scripts/build_compute_kit.py --offline
python3 scripts/build_compute_kit.py --verify-only
```

The builder validates each wheel before extraction, rejects unsafe paths,
extracts only wheel root plus `purelib`/`platlib`, omits unneeded wheel scripts
and shared-data payloads, writes a `-S` wrapper for the pinned interpreter so
mutable global site-packages stay excluded, and then makes the complete runtime
tree read-only. A build is accepted only when its
name/mode/content tree hash equals the manifest.

Runtime assembly checks the interpreter and manifest pins, host/ABI, read-only
tree, full runtime-tree hash, exact imports and package versions, a NetworkX
triangle, a SymPy factorization, and Glucose4 SAT/UNSAT instances. The same
tree/manifest/interpreter pins are checked again immediately before every Pi
prompt and emitted in the runtime identity receipt.

## Agent boundary

The kit's `bin` directory is first on agent `PATH`; its `site-packages` is the
sole campaign `PYTHONPATH`, with user-site loading and bytecode writes disabled.
Both ordinary bash calls and durable long jobs receive that environment.
Seatbelt permits agents to read/execute the kit but permits writes only inside
their own workspace, so one life cannot mutate the shared apparatus for peers.
The compute kit supplies methods, not mathematical authority: generated graphs,
SAT assignments, unsatisfiability claims, symbolic identities and bounds still
need the target-specific artifact/verifier contract and honest PMW claim ceiling.

## Portability and residual risk

V1 is intentionally host-pinned to CPython 3.11.5 on Darwin arm64, including a
native python-sat wheel. A host, interpreter, ABI or executable-byte change is a
readiness blocker; it is not repaired by choosing a nearby wheel automatically.
The recorded wheel and license hashes provide reproducibility and provenance,
not an independent audit of all upstream package source or native solver code.
For a claim whose credibility depends on solver correctness, retain the exact
instance/model or proof certificate and seek an independent checker under the
target's verification contract.
