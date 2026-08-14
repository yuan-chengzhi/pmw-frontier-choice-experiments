.PHONY: check readiness compute-kit compute-kit-verify

check:
	python3 -m unittest discover -s tests -v
	python3 scripts/verifier_preflight.py --check-existing >/dev/null
	python3 scripts/readiness.py --expect-blocked >/dev/null

readiness:
	python3 scripts/readiness.py

compute-kit:
	python3 scripts/build_compute_kit.py

compute-kit-verify:
	python3 scripts/build_compute_kit.py --verify-only
