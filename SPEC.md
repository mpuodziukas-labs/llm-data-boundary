# Spec

Goal: a policy gate that decides per request whether text may go to a given LLM provider (ALLOW, REDACT-THEN-ALLOW or DENY) and writes a hash-chained evidence record for each decision.

## Commands

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | each case directory produces its expected decision; `make test` runs it in a scratch copy because it rewrites PROOF.json |
| tests | `make test` | the steps in the Makefile test target pass; it prints `need: pip install pytest` and exits 1 when pytest is missing |
| mutants | `make mutants` | exit 1 if any mutant survives or if fewer than 3 are defined |
| regen | `make regen` | nothing is generated, a cold clone stays clean |
| check | `make check` | every tracked python file compiles and SPEC.md exists |

Limits: see the README.
