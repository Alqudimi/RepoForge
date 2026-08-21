# Changelog

All notable changes to RepoForge are documented here.

## [Unreleased]
### Added
- New `python_metadata_rule` to validate `pyproject.toml` health (PYP001, PYP002, PYP003).
- Security rule `SEC002` to detect the presence of `.env` files in the repository.
- Robust JSON error handling in CLI for `baseline` and `compare` commands.
- Protocol-based `Rule` definition in `models.py` for better type safety.

### Fixed
- CLI now exits gracefully with a clear error message on corrupted reports instead of a traceback.

## [0.1.0] - 2026-08-21

### Added

- Deterministic offline repository scanner.
- Documentation, testing, CI, dependency, security, and maintainability rules.
- Transparent category scores and policy exit codes.
- Terminal, Markdown, JSON, and SARIF reporters.
- Baseline fingerprints and compare command.
- Unit and integration coverage for core safety and reporting behavior.
