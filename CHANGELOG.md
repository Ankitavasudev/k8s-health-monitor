# Changelog

All notable changes to this project are documented here. The format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-09

### Added

- A release workflow: every `v*` tag runs the test suite, builds a wheel and an
  sdist, verifies the wheel in a clean virtualenv, and attaches both artifacts
  to the GitHub release.
- A test that fails when `pyproject.toml` and `k8s_monitor.VERSION` drift apart.
- `dev` extra (`pip install -e ".[dev]"`) so development and release use the
  same dependency set.

### Changed

- `--version` prints a stable program name instead of the full interpreter path
  on Windows.
- Minimum supported Python is 3.10; CI now tests 3.10 through 3.13.
- License metadata uses PEP 639 (`license = "MIT"`, `license-files`).

## [1.1.0]

- Prometheus exporter, HTML report, namespace comparison, demo mode.

## [1.0.0]

- First release: node, pod and deployment health plus resource accounting.
