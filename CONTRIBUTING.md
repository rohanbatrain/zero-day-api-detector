# Contributing

Thanks for taking a look at the project. This is a research-grade reference
implementation, so changes should stay small, measured and reproducible.

## Development setup

```bash
git clone https://github.com/rohanbatrain/zero-day-api-detector.git
cd zero-day-api-detector
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/run_pipeline.py
python -m pytest
```

The pipeline generates the synthetic dataset and model locally. Those files
are intentionally ignored by Git. Do not commit generated data, model
binaries, telemetry or logs.

## Before opening a pull request

Run the same gates CI runs:

```bash
ruff check .
python -m pytest
python scripts/run_pipeline.py
cd dashboard/tests && npm ci && npm test && cd ../..
./scripts/verify_all.sh
```

`verify_all.sh` also starts the service, exercises the dashboard and checks
the live API. It skips the Docker mirror load test when the stack is not up.

## Pull request expectations

* One focused change per PR; explain the problem and the measured effect.
* Add or update tests for behaviour changes.
* Keep the fail-open contract: scoring must never block the protected API.
* Do not add request bodies, raw IPs, secrets or customer data to logs,
  telemetry, fixtures or screenshots.
* Update `README.md`, `docs/` and `CHANGELOG.md` when behaviour or defaults
  change.
* CI must be green (lint, tests on Python 3.10–3.12, dashboard tests, Docker
  build, CodeQL).

## Commit style

Short imperative subject lines, for example:

```
Add API-key auth for admin endpoints
Fix cold-window baseline substitution
```

## Security

Never report a vulnerability in a public issue. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the
Apache License 2.0 (see [LICENSE](LICENSE)).
