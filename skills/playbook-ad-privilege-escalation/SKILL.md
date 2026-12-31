---
name: playbook-ad-privilege-escalation
description: Turn a foothold into domain rights - ACL abuse, Kerberos delegation, AD CS certificate abuse, NTLM coercion and relay - and prove the credential the path yields. Use when you hold a domain account and want a path to higher privilege.
---

# Active Directory privilege escalation

Claim classes: `credential_reuse`, `weak_credentials`. A path is only worth reporting when it ends in something the server can check: a credential it recovers. The claim at the end of this playbook is that check. A path described without one rests on your word.

## Before you act

- **Many steps here change the domain.** Resetting a password, adding a group member, writing a delegation attribute or enrolling a certificate are writes. Do them only where the scope allows, note each one, and undo what you can when the engagement ends.
- **Start from the graph.** The enumeration playbook's attack-path collection names the shortest routes to higher privilege; work the one with the fewest writes first.
- **decoy_check anything that looks too easy**: a deliberately weak ACL on a bait object is a tripwire.

## Method

1. **ACL abuse.** An object you have rights over (`GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `ForceChangePassword`) is a step up:
   - Over a user: reset its password (a write you must be allowed to make). You now know the cleartext, so prove it as a login.
   - Over a group: add an account you control, then use the rights the group carries.
   - Over a computer: configure resource-based constrained delegation to it, then mint a service ticket as any user.
2. **Kerberos delegation.**
   - **Unconstrained**: a host with it, plus a coerced authentication from a domain controller, hands you the controller's ticket.
   - **Constrained and resource-based**: impersonate a privileged user to a service the account may delegate to, and reach that service as them.
3. **AD CS (certificates).** Find misissued templates and enrol:
   `certipy find -u user@corp.example.com -p pass -dc-ip DC-IP -vulnerable`
   An ESC1-style template lets you request a certificate as another account; `certipy req` gets it, and `certipy auth` turns the certificate into a Kerberos ticket and the account's NT hash. Shadow credentials (`certipy shadow auto`) over a target you control do the same.
4. **Coercion and relay.** Make a domain host authenticate to you and relay it with `ntlmrelayx.py` to a service without signing (LDAP, AD CS web enrolment). The relay can grant you rights or enrol a certificate; approval and scope apply, because this reaches a third machine.
5. **Carry the win.** The password, hash or certificate the path yields goes to insert_assets, bound to the account it impersonates, and proven below.

## What is not this bug

- A writable ACL or a delegation attribute on its own is a path, not a result. Report it as a lead, with the graph, and keep it unproven until it yields a credential.
- A Kerberos ticket (a golden, silver or delegation ticket, a certificate you have not exchanged) is reported without a claim: the oracle checks a login, not a ticket. Exchange the certificate for a hash with `certipy auth`, then prove the hash.
- A coercion or relay that reaches a host outside the scope is off limits, however reachable it is.

## Proof

The credential the path produced. From a certificate or shadow credentials, `certipy auth` returns an NT hash; prove it by pass-the-hash over SMB:

```json
{
  "class": "credential_reuse",
  "oracle": "auth_check",
  "service": "smb",
  "target": "dc01.corp.example.com",
  "domain": "CORP",
  "username": "DC01$",
  "nt_hash": "fc525c9683e8fe067095ba2ddc971889"
}
```

A password you reset or recovered is proven with `password` and service `ldap` or `smb` instead.

- Give the account's `domain`; for a machine account the `username` ends in `$`. Pick `credential_reuse` for a hash or password a path handed you, `weak_credentials` for one you cracked.
- That is **one failed login on the account**: leave the claim out where a single failure locks it.
- The secret is stored with the finding; do not repeat it in the summary. A ticket you never exchanged for a login is reported without a claim.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
