# Contributing to NetMapper

Thank you for your interest in contributing to **NetMapper**!

## Development Setup

1. Clone the repository and create a Python 3.12+ virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```
2. Run the automated test suite before making changes:
   ```bash
   pytest tests -v
   ```

## Engineering & Security Standards

- **Authorization-First**: Never bypass the Authorized Network Scope Gate (`is_target_in_authorized_scope`).
- **No Stealth/Evasion/Exploitation**: Do not add stealth scanning flags, firewall evasion, credential brute-forcing, or exploit payloads.
- **Safe Subprocess Execution**: Always pass argument arrays with `shell=False`.
- **Versioning Policy**: Immutable release snapshots live under `versions/vX.Y.Z/`. Never overwrite an existing version directory.

## Pull Request Checklist

- [ ] All `pytest tests -v` tests pass.
- [ ] New functions/classes include concise docstrings.
- [ ] Documentation (`docs/` and `CHANGELOG.md`) updated if applicable.
