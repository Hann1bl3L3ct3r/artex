---
name: playbook-ad-credential-access
description: Dump Active Directory secrets once you hold enough rights - DCSync, the NTDS database, SAM and LSA - and prove a recovered NT hash authenticates by pass-the-hash. Use after a privileged foothold on a domain host or account.
---

# Active Directory credential access

Claim classes: `credential_reuse`, `weak_credentials`. The work is proven when a hash you dumped is shown to log in, with the claim at the end of this playbook. A dump of secrets with no proof that one works rests on your word; the claim is what removes that.

## Before you dump

- **Confirm you are allowed to.** Dumping domain secrets is high impact and loud. Check the task's scope says so, and prefer the narrowest dump that answers the question over the whole database.
- **Know what each method touches.** DCSync reads over the replication protocol and writes nothing. Reading the `NTDS.dit` file or `SAM` from disk needs the shadow copy or the registry hives, again read-only. Reading LSASS memory touches a live process; do it only where the scope allows.
- **Credentials the operator gave you** are for getting in, not a finding. The point here is the secrets you reach once in.

## Method

1. **DCSync** (with replication rights, such as a Domain Admin or an account granted them): pull one account's hash, or the whole directory:
   `secretsdump.py corp.example.com/admin:pass@DC-IP -just-dc-user krbtgt`
   or `nxc smb DC-IP -u admin -p pass --ntds` for the database. Start with one account unless the scope asks for the set.
2. **Local SAM and LSA** on a host you hold: `secretsdump.py admin:pass@HOST-IP`, or `nxc smb HOST-IP -u admin -p pass --sam --lsa`. The LSA secrets often hold a service account password in the clear and cached domain logons (`$DCC2$`), which go to hash_identify.
3. **LSASS**, where the scope allows reading a live process: `nxc smb HOST-IP -u admin -p pass -M lsassy`. Treat what comes back as the credentials of everyone who logged on there.
4. **Sort what you got.** Each line is `user:rid:lm:nt:::`; the fourth field is the NT hash. Pass it to hash_identify, which reads the dump line and marks the NT hash. A 32-hex NT hash cracks fast against a word list if you want the cleartext, but it does not need cracking to be used or proven: it goes straight to pass-the-hash below.
5. **Record and move.** Put each working hash in insert_assets, bound to the account. A hash that logs in is how the lateral-movement step reaches the next host.

## What is not this bug

- A hash you dumped but never showed to work is a lead. Prove at least one before you call it credential access.
- A `$krb5tgs$`, `$DCC2$` or NetNTLMv2 line is slow and salted: hash_identify names its mode for offline cracking. It is not passed as a hash, and it is not proven here until it cracks to a password (then use the password-attacks claim).
- A trove of hashes sitting in a share or a file with no control around it may be planted; run it through decoy_check, and never use a canary hash.

## Proof

A dumped NT hash, shown to authenticate without being cracked. The server logs in over SMB with the hash, logs in once with a random hash for the same account, and logs in again:

```json
{
  "class": "credential_reuse",
  "oracle": "auth_check",
  "service": "smb",
  "target": "dc01.corp.example.com",
  "domain": "CORP",
  "username": "Administrator",
  "nt_hash": "fc525c9683e8fe067095ba2ddc971889"
}
```

- `service` is `smb` and the credential is `nt_hash` (32 hex, or the `LM:NT` form, or a whole `user:rid:lm:nt:::` line). Give the account's `domain`. A cracked cleartext is proven with `password` and service `ldap` or `smb` instead.
- That is **one failed login on the account**: leave the claim out where a single failure locks it, and say so in the finding.
- Pick the class by meaning: `credential_reuse` for a dumped hash reused to log in, `weak_credentials` for one you then cracked to a weak password.
- Do not submit the `krbtgt` hash as a login (it is not a logon account); its value is a golden ticket, which is reported without a claim.
- The hash is stored with the finding; do not repeat it in the summary.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
