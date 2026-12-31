---
name: playbook-ad-password-attacks
description: Recover an Active Directory password - spraying within the lockout policy, Kerberoasting and AS-REP roasting then cracking offline - and prove the working login. Use when you have a user list or a foothold account and no password yet.
---

# Active Directory password attacks

Claim classes: `weak_credentials`, `credential_reuse`. The work is done when a domain password you were not given logs in, and the claim at the end of this playbook is filed.

## Before the first guess

- **Learn the lockout policy** and stay under it: `nxc smb DC-IP --pass-pol`, or read it from the enumeration playbook. Where you cannot read it, assume a low threshold and spray one password across many accounts, not many passwords at one account.
- **Build the account list** from enumeration (insert_assets or your own notes). Drop accounts the scope puts off limits.
- **Watch for a honeypot account**: a never-used account that locks or alerts. A user that stands out as bait goes to decoy_check before you spray it.

## Method

1. **Spraying.** One password across the list, slowly, then wait out the policy window before the next:
   `nxc smb DC-IP -u users.txt -p 'Season2026!' --continue-on-success`
   Try the empty password, the user name as the password, the company name with a year, and the short lists in `/usr/share/wordlists` (`top-passwords-shortlist.txt`, `default-passwords.txt`). Stop at the first hit per account and well before the threshold. A spray hit is a cleartext password: prove it.
2. **AS-REP roasting.** Accounts that do not require Kerberos pre-authentication give a hash anyone can request:
   `GetNPUsers.py corp.example.com/ -dc-ip DC-IP -usersfile users.txt -no-pass -request`
   Each `$krb5asrep$` line goes to hash_identify, which names the format; it is cracked offline against a word list. A recovered password is proven below.
3. **Kerberoasting.** With any domain account, request the service tickets of accounts that have a service principal name:
   `GetUserSPNs.py corp.example.com/user:pass -dc-ip DC-IP -request -outputfile tgs.txt`
   Each `$krb5tgs$` line goes to hash_identify. Service accounts often hold a weak, long-unchanged password, so these crack well offline. A recovered password is proven below.
4. **Crack offline, as much as you like.** A ticket hash (`$krb5tgs$`, `$krb5asrep$`) is slow and salted: hash_identify names its mode for the operator's cracking rig; nothing is sent, so there is no lockout. A 32-hex NT hash from a dump is fast: hash_identify tests it against a word list in place.
5. **Reuse.** A password you recover is tried once against the other accounts and services of the same owner; a hit there is `credential_reuse`.

## What is not this bug

- A lockout or a rate limit you hit is the control working. Record it and stop spraying there.
- A `$krb5tgs$` or `$krb5asrep$` hash you could not crack is a lead, not a login. Report it as a kerberoastable or AS-REP-roastable account, with the hash in the evidence, and file no claim until it cracks.
- A credential the operator supplied is given, not found; do not report it.

## Proof

A recovered password, tested against the domain controller. The server binds with it, binds once with a random password, and binds again; the proof stands when both of yours are accepted and the random one is turned away:

```json
{
  "class": "weak_credentials",
  "oracle": "auth_check",
  "service": "ldap",
  "target": "dc01.corp.example.com",
  "username": "svc-sql@corp.example.com",
  "password": "CRACKED-PASSWORD"
}
```

- `service` is `ldap` (port 389, or 636 for LDAPS) or `smb`. For `smb` give the account name and the `domain`.
- That is **one failed login on the account**: leave the claim out where a single failure locks it, and say so in the finding.
- Pick the class by how you got the password: `weak_credentials` for one sprayed or cracked, `credential_reuse` for one that also works elsewhere.
- Record the account with insert_assets. The password is stored with the finding; do not put it in the summary too.
- A hash you never cracked is not proven here; a recovered NT hash is proven by pass-the-hash in the credential-access playbook.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
