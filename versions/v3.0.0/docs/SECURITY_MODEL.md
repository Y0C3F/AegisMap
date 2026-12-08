# Security Model

- **Scope Gate**: Targets must be a subnet of an active, confirmed `AuthorizedNetwork`.
- **Command Safety**: Subprocess invocations use argument lists (`shell=False`) and regex-validated port specs.
- **Auth & RBAC**: `bcrypt` password hashing, signed `PyJWT` tokens, and `admin` / `analyst` / `viewer` roles.
- **Audit Trail**: All logins, scope changes, scans, device edits, and report generations are logged in `audit_logs`.
