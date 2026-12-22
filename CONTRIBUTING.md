# Contributing

Set up, on Windows use `.venv\Scripts\python` in place of `.venv/bin/python`:

```
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

Before a pull request:

```
.venv/bin/python -m ruff format --check .
.venv/bin/python -m ruff check .
.venv/bin/python -m mypy
.venv/bin/python -m pytest
```

If you change the HTML report, also run the browser checks. They use Chrome.

```
npm ci
npm run test:e2e
npm run screenshots
```

A new sample call goes in `permreach/probes.py`. It needs a reason, the address of the vendor page that documents the behaviour, a rule that reaches it in `test_risky_rules`, and, if a narrow version of that rule is common, an entry in `SAFE`. A change to matching or precedence needs a row in `docs/semantics.md`.

Tests use invented data only. Never commit a real agent configuration, and do not commit a `.claude` folder with fixtures in it: an agent that opens this repository would apply it.
