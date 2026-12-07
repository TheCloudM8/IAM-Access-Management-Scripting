# IAM Access Management Simulator

A small Python program that models AWS IAM-style access control using object-oriented design. Users can only perform actions their policy explicitly allows, admins must enable MFA before acting, and every admin action, successful or not, is written to an audit log.

## Features

- **Explicit permissions:** an action is denied unless the user's policy lists it
- **Input validation:** rejects malformed actions (anything not in `service:Action` format) and duplicates
- **MFA enforcement:** admin accounts can't perform any action until MFA is enabled
- **Account status:** disabled accounts are denied every action
- **Audit logging:** records every grant, revocation and account change, including failed attempts

## Class Design

| Class | Role | Key Attributes | Key Methods |
|---|---|---|---|
| `AccessPolicy` | Supporting class | `policy_name`, `description`, `allowed_actions`, `policy_type` (default: `Customer managed`) | `allows()`, `add_action()`, `remove_action()`, `__str__()` |
| `IAMUser` | Parent class | `username`, `account_id`, `policy`, `mfa_enabled` (default: `False`), `is_active` (default: `True`) | `enable_mfa()`, `disable_account()`, `can_perform()`, `display_info()` |
| `AdminUser` | Child class (inherits from `IAMUser`) | `admin_level`, `audit_log` | `grant_action()`, `revoke_action()`, `disable_user()`, `can_perform()` (override), `display_info()` (override) |

**Inheritance:** `AdminUser` extends `IAMUser` with `super().__init__()`, adds admin-only attributes and methods, and overrides `can_perform()` to require MFA.

**Composition:** every `IAMUser` stores an `AccessPolicy` object as its `policy` attribute. Permission checks are delegated to it (`self.policy.allows(action)`), and admins modify other users' permissions through it (`user.policy.add_action(action)`).

## How Permission Checks Work

`can_perform(action)` returns `True` only when:

1. The account is active
2. The attached policy explicitly allows the action
3. MFA is enabled (admin accounts only)

## Project Structure

```
RaphaelAssignment7class.py   # Class definitions: AccessPolicy, IAMUser, AdminUser
RaphaelAssignment7.py        # Main program: creates objects and demonstrates each class
```

## Getting Started

Requires Python 3.8 or later. No external packages.

```bash
git clone <your-repo-url>
cd <repo-folder>
python RaphaelAssignment7.py
```

## Example Output

```
--- Admin 1 ---
User: admin_greg (account 444444444444)
  Active: True | MFA: False
  Policy: SecurityAdmin: IAM and logging control - (iam:CreateUser, iam:DeleteUser)
  Admin level: Security
  Audit log entries: 0
Can delete users (MFA off): False
Can delete users (MFA on): True
Invalid action 'bad action'. Use the following schema - service:Action.
User: admin_greg (account 444444444444)
  Active: True | MFA: True
  Policy: SecurityAdmin: IAM and logging control - (iam:CreateUser, iam:DeleteUser)
  Admin level: Security
  Audit log entries: 2
  Log: Granted s3:PutObject to graphael3
  Log: Failed to grant bad action to graphael3
```

## Possible Extensions

- Wildcard actions (e.g. `s3:*`) and explicit deny statements
- Resource-level permissions (ARNs)
- Timestamps on audit log entries
- Saving users, policies and logs to a file or database
- Modeling AI agent identities with scoped permissions and approval gates for high-impact actions

## Disclaimer

This is a learning project. It simulates a simplified version of IAM concepts and is not affiliated with or connected to AWS.

## Author

**Gregory Raphael Jr.**
[LinkedIn](https://www.linkedin.com/in/gregoryraphaeljr/)
