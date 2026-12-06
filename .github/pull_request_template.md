## Summary

<!-- What changed and why? -->

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Model / evaluation change
- [ ] Documentation
- [ ] Deployment / CI

## Verification

- [ ] `ruff check .`
- [ ] `python -m pytest`
- [ ] `python scripts/run_pipeline.py`
- [ ] `cd dashboard/tests && npm ci && npm test`
- [ ] `./scripts/verify_all.sh`
- [ ] Docker image builds (`make docker-build`)

## Safety checklist

- [ ] The mirror path remains out-of-band and fail-open.
- [ ] No request bodies, raw IPs, secrets or customer data are logged or committed.
- [ ] New/changed config has a safe default and is documented in `.env.example`.
- [ ] Production behaviour was checked with `APP_ENV=production` if applicable.
- [ ] `CHANGELOG.md` updated for user-visible changes.
