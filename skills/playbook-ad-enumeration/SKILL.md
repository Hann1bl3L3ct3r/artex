---
name: playbook-ad-enumeration
description: Map an Active Directory domain - users, groups, SPNs, delegation, ACLs, password policy, shares - from a null session or a domain account, and prove any login it turns up. Use when an AD domain is in scope.
---

# Active Directory enumeration

Claim classes: `default_credentials`, `weak_credentials`, `credential_reuse`. Enumeration draws the map; the work is proven when a login it hands you is shown to work with the claim at the end of this playbook.

## Before the first query

- **Read the task's scope and constraints.** The domain controllers in scope, accounts to leave alone, and any limit on login attempts decide what follows. Enumeration is read-only; keep it that way.
- **Find the domain controllers.** From a host list, the machines with 88, 389 and 445 open. From DNS, the `_ldap._tcp.dc._msdcs` SRV record (`dnsx` or `dig`). Record them with insert_assets.
- **Learn the lockout policy early**, so later guessing stays under it: `nxc smb DC-IP --pass-pol`, or read it over LDAP.

## Method

1. **With no credentials (a null or guest session).**
   - `nxc smb DC-IP` for the host name, domain, OS and SMB signing posture.
   - `rpcclient -U "" -N DC-IP` then `enumdomusers`, `querydispinfo`; or `nxc smb DC-IP -u '' -p '' --rid-brute` to turn RIDs into account names.
   - `ldapsearch -x -H ldap://DC-IP -s base namingContexts` for the directory root, and an anonymous subtree read where the domain allows it.
   - Shares readable by everyone: `smbclient -L //DC-IP -N` and read any that open; `SYSVOL` and `NETLOGON` carry logon scripts and Group Policy.
2. **With a domain account (any one).**
   - Users, groups and their membership, and the password policy, over LDAP or with `nxc ldap DC-IP -u user -p pass --users --groups --pass-pol`.
   - Accounts with a service principal name (kerberoastable) and accounts that do not require pre-authentication (AS-REP roastable): hand these to the password-attacks playbook.
   - Delegation: accounts and computers trusted for delegation, constrained or unconstrained, and `ms-DS-MachineAccountQuota` for who may add a machine.
   - The attack-path graph: `nxc ldap DC-IP -u user -p pass --bloodhound --collection All`, then read the shortest paths to Domain Admins.
3. **Read what the directory stores in the clear.**
   - Group Policy Preferences passwords (`cpassword`) under `SYSVOL`: the AES key is public, so these decrypt to a working password. decoy_check the file first; a planted credential is a tripwire.
   - LAPS and the password fields of managed accounts, where your account may read them.
   - A password left in a user `description` or `comment`, or in a logon script.

## What is not this bug

- A readable share, a verbose directory or a valid user name is a lead, not a login. Report enumeration as facts and traffic, not as a credential finding.
- A session that needs no password (anonymous bind, open share) is missing authentication, a finding of its own, not one of the classes here.
- A credential the operator supplied (list_credentials, where you have it) is given, not found; use it to enumerate, do not report it.
- A share full of inviting secrets with no control may be a decoy; pass what it showed to decoy_check before you build on it.

## Proof

A password the enumeration recovered (from `cpassword`, a description field or a script), tested against the domain. The server binds to the directory with it, binds once with a random password, and binds again:

```json
{
  "class": "credential_reuse",
  "oracle": "auth_check",
  "service": "ldap",
  "target": "dc01.corp.example.com",
  "username": "svc-backup@corp.example.com",
  "password": "RECOVERED-PASSWORD"
}
```

- `service` is `ldap` for a bind the domain controller answers (port 389, or 636 for LDAPS), or `smb` for a login over SMB. `username` is a user principal name (`user@domain`) or a bind DN for `ldap`; for `smb` give the account name and the `domain`.
- Pick the class by where the credential came from: `default_credentials` for a built-in or vendor default, `weak_credentials` for one guessed or cracked, `credential_reuse` for one found in the domain that also logs in.
- Record the working account with insert_assets so later steps use it instead of guessing. The password is stored with the finding; do not repeat it in the summary.
- A found NT hash is proven by the credential-access playbook (service `smb`, `nt_hash`), not here.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
