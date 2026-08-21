# Contributing to RepoForge

Thank you for helping make repository quality more explainable. Before proposing a change, please read `PRODUCT.md` so that new functionality remains local, deterministic, safe, and evidence-driven.

## Development setup

Use Python 3.11 or newer, create a virtual environment, and install development dependencies with `pip install -e '.[dev]'`. Run `pytest`, `ruff check .`, `mypy src`, and `bandit -q -r src` before opening a pull request.

## Pull requests

Keep changes focused and use Conventional Commit-style messages such as `feat: add Rust manifest rule` or `fix: avoid symlink traversal`. New rules must include positive, negative, and edge-case tests. Findings must not include secret values in evidence. Documentation and CLI help must be updated when behavior changes.

## Design expectations

Prefer small pure functions and typed dataclasses. Do not execute repository code, add network calls to the scanner core, or introduce a runtime dependency without explaining its security and maintenance value. A rule should be deterministic, identify its evidence location, and provide an actionable remediation.

## Issues

Use the issue templates when available. Include the RepoForge version, Python version, operating system, command, sanitized repository shape, and the smallest reproduction. Never attach private source code or credentials.
