# SECPAC

> **Support SECPAC:** [Sponsor on GitHub](https://github.com/sponsors/Aarham-Super) to support ongoing development and get your name in a future README, or unlock Pro commands through a sponsored or licensed tier.

**Secure Environment Config & Protected Access Controller** — a lightweight, structured alternative to `.env` for **Node.js and Python**. Keep your configuration workflow consistent across CLI terminals and application code with optional password gating, key-only inspection, `.secpacignore` filtering, and account-bound Pro entitlements.

## Table of Contents

- [Links & Community](#links--community)
- [What It Does](#what-it-does)
- [Project Files & Layout](#project-files--layout)
- [Installation](#installation)
  - [Node.js (npm)](#nodejs-npm)
  - [Python (PyPI)](#python-pypi)
  - [Windows Package Manager (winget — pending)](#windows-package-manager-winget--pending)
  - [Windows `PATH` Conflicts & Troubleshooting](#windows-path-conflicts--troubleshooting)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
  - [Core Config Commands](#core-config-commands)
  - [Pro & Licensing Commands](#pro--licensing-commands)
- [Activation & Licensing Architecture](#activation--licensing-architecture)
- [Pro Plans & Pricing](#pro-plans--pricing)
- [Ignore Rules (`.secpacignore`)](#ignore-rules-secpacignore)
- [Example `.secpac` File](#example-secpac-file)
- [Workflows (Local Dev, CI/CD, Multi-Service)](#workflows-local-dev-cicd-multi-service)
- [Security Notes & Threat Model](#security-notes--threat-model)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Author & License](#author--license)

## Links & Community

- **GitHub Repository:** https://github.com/Aarham-Super/secpac
- **npm (Node.js):** https://www.npmjs.com/package/secpac
- **PyPI (Python):** https://pypi.org/project/secpac/
- **Reddit Community:** `[Secpac SubReddit](https://www.reddit.com/r/secpac)` — feature requests, bug reports, CLI tips, and security discussions

## What It Does

Manage API keys, database URLs, service tokens, and runtime flags from one `.secpac` file instead of scattering raw `.env` files across services.

Key capabilities include:

- **Unified Node.js & Python APIs:** Load config in scripts and apps using consistent helpers.
- **Key-only inspection:** Audit variable names with `secpac keys` without dumping values into terminal logs or screen shares.
- **Optional password gating:** Use `.secpac.lock` via `secpac set-pass` to add a lightweight local workflow check.
- **Exclusion lists:** Filter out noisy or non-managed keys with `.secpacignore`.
- **Account-bound Pro entitlements:** Verify GitHub-linked subscriptions, passes, and server-side entitlements through the license Worker.

## Project Files & Layout

A typical repository using SECPAC looks like this:

```text
my-project/
├── .secpac              # Local key-value configuration (keep out of Git)
├── .secpac.lock         # Project password gate metadata (keep out of Git)
├── .secpacignore        # Keys excluded from management (safe to commit)
├── src/
│   ├── index.js         # Node.js entry point
│   └── app.py           # Python entry point
└── README.md

~/.secpac/
└── license.json         # Local device token for Pro verification (never commit)
