# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 2.x     | :white_check_mark: |
| < 2.0   | :x:                |

## Reporting a Vulnerability

Please report security vulnerabilities through GitHub's private vulnerability reporting feature.

Do **not** open a public GitHub issue for security vulnerabilities. If private vulnerability reporting is unavailable, contact the maintainers privately through GitHub.

## Disclosure Process

1. Vulnerability reported privately
2. Maintainers validate and assess impact
3. Fix developed and tested
4. Coordinated disclosure with reporter
5. Public advisory published after fix is available

## Security-Related Configuration

- **No native `RegExp`** in `packages/core/` — enforced by `npm run verify:no-regexp`
- **Zero runtime dependencies** in `packages/core/` — only Web Crypto APIs
- **No raw PII** in logs, audit chains, or SARIF exports
- **Hardcoded provider allowlist** in `worker/` — no arbitrary upstream URLs