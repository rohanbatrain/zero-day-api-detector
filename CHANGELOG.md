# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

* API-key authentication for ingest, feedback and administrative endpoints.
* Fail-closed production configuration validation (`APP_ENV=production`).
* Optional model artifact SHA-256 verification and hot-reload checks.
* Security headers, request-size limits and trusted-host configuration.
* CI (lint, Python 3.10–3.12 tests, dashboard tests, Docker build, CodeQL).
* Dependabot, issue templates, contribution and security policies.
* Production deployment and operations runbooks.

### Changed

* Docker image runs as a non-root user and can bootstrap a model on first run.
* Compose reference stack trains the model once, then serves it from volumes.
* Dependencies now have upper bounds and development tooling is separate.
* `verify_all.sh` works outside a local virtualenv and uses `npm ci`.
* API docs and the OpenAPI schema are disabled when `APP_ENV=production`.

## [1.0.0] - 2026-09-18

* Initial public release: Phase 1 offline pipeline, Phase 2 scoring service,
  Phase 3 shadow-mode deployment, Phase 4 streaming and retraining.
