# Contributing to sing-box-doctor

Thanks for helping people leak less DNS. 🎉

## Ground rules

- **Zero runtime dependencies.** Standard library only, Python 3.10+.
- **Offline and read-only.** Checks must never make network requests or modify the config.
- **No false certainty.** A check that fires on a deliberate, valid design should be `warn`/`info`, not `error`. Reserve `error` for leaks, dangling references, and exposed control surfaces.
- **Never commit real configs.** Examples must use fake UUIDs, `example.com`, and placeholder keys.

## Adding a check

1. Add the logic to the matching `_check_*` function in `src/sing_box_doctor/checks.py` (or a new one, wired into `audit_config`).
2. Give it a stable, namespaced code: `area/short-name` (e.g. `dns/plaintext`). Codes are part of the public interface — don't rename existing ones.
3. Write the message for a tired human at 2 a.m.: what is wrong, why it matters, and a `hint` with the concrete fix.
4. Add a test in `tests/` that trips the check and, if applicable, one that proves the fixed config stays clean. If the check should fire on the broken example, add it to `examples/bad-config.json` and the expected set in `test_bad_config_trips_the_major_checks`.
5. Update the checks table in both READMEs and add a `CHANGELOG.md` entry under *Unreleased*.

## Running tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests   # no install needed
pip install -e ".[test]" && python3 -m pytest          # or with pytest
PYTHONPATH=src python3 -m sing_box_doctor examples/good-config.json
PYTHONPATH=src python3 -m sing_box_doctor examples/bad-config.json  # exits 1
```

## Reporting a leak pattern

Open an issue with a **minimal, redacted** config fragment that demonstrates the problem. Replace UUIDs, server addresses, and keys with placeholders before posting.
