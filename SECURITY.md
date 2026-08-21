# Security Policy

## Scope

RepoForge is a local static analyzer. It must not execute repository code, follow symlinks outside the selected root, print detected secret values, or make network requests during a scan.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Contact the maintainer privately through the security contact configured on the GitHub profile, including a minimal reproduction, impact, affected version, and suggested mitigation. Remove all real secrets and private source code from the report.

## Supported versions

Only the latest released version and the current `main` branch receive security fixes until a stable support policy is published.

## Secure development

CI runs tests, linting, type checking, and Bandit. New rules must preserve path isolation and secret redaction.
