---
name: playbook-credentials
description: Test logins for default, weak and reused credentials - SSH, FTP, databases, Redis, HTTP Basic, admin panels and web forms - within the lockout policy, and prove a working login with an auth_check claim. Use when a service or a page asks for a user name and a password.
---

# Default, weak and reused credentials

Claim classes: `default_credentials`, `weak_credentials`, `credential_reuse`. The work is done when a login you were not given works, you know what it reaches, and the claim at the end of this playbook is filed.

## Before the first guess

- **Read the task's constraints.** A limit on login attempts, a ban on guessing or a list of accounts to leave alone decides what follows.
- **Learn the lockout policy**, and where you cannot, assume five failures lock an account. For a Windows domain ask for it (`nxc smb HOST -u USER -p PASS --pass-pol`). For a web form watch what two failures on an account of your own do: a counter, a delay, a captcha.
- **Credentials the operator supplied** (list_credentials, where you have it) are given, not found. Use them to get in; do not report them.

## Method

1. **List the doors.** Services from list_assets and your scans: SSH, FTP, Telnet, databases (PostgreSQL, MySQL, SQL Server, MongoDB), Redis, SNMP, SMB, and management pages (Tomcat manager, Jenkins, Grafana, RabbitMQ, router and printer panels). On the web: login forms, HTTP Basic realms, API keys in documentation.
2. **Defaults first.** The product's documented default account, then the short lists in `/usr/share/wordlists`: `default-passwords.txt`, `ssh-betterdefaultpasslist.txt`, `top-usernames-shortlist.txt`, `top-passwords-shortlist.txt`. Also the empty password, the user name as the password, and for SNMP the communities `public` and `private` with snmpwalk.
3. **No password at all.** Anonymous FTP, Redis without a password, a database with trust authentication, an unauthenticated management API. That is missing authentication: a finding of its own, and not one of the classes here.
4. **Reuse.** A credential found on the target (a configuration file, a repository, a response) goes to decoy_check first; a canary token is planted to raise an alarm, so do not use one. Then try it once on each other service of the same owner: the application's database, SSH, the administrative page.
5. **Guessing.** Few accounts, short lists, slowly, and one password across many accounts rather than many passwords on one:
   `hydra -L users.txt -P /usr/share/wordlists/top-passwords-shortlist.txt -u -t 2 -f ssh://HOST`
   The same with `ftp://`, `postgres://`, `redis://` and `http-get://HOST/PATH` for Basic. For a form, `http-post-form` with the text of the failure page. Stop at the first success, and stop before the lockout threshold.
6. **Offline, as much as you like.** A hash goes to hash_identify, with a word list to test it. A JSON Web Token signed with HMAC goes to jwt_token (crack). Nothing is sent, so there is no lockout.
7. **On success.** Log in once, read who you are (`id`, `select current_user`, the account page) and stop. Record the credential with insert_assets, so that other work uses it instead of guessing again. Change nothing.

## What is not this bug

- A login that accepts every password is not a weak password; see step 3.
- A lockout or a rate limit you ran into is the control working. Record it as a fact and stop guessing there.
- A valid user name is a lead (enumeration), not a login.
- A shell or a panel that lets anyone in with any password, with secrets lying about, may be a decoy. Pass what it showed to decoy_check before you build on it.

## Proof

A service the server can log in to itself:

```json
{
  "class": "default_credentials",
  "oracle": "auth_check",
  "service": "ssh",
  "target": "10.0.0.5:22",
  "username": "admin",
  "password": "admin"
}
```

HTTP Basic, from the recorded request that carried the `Authorization` header:

```json
{
  "class": "weak_credentials",
  "oracle": "auth_check",
  "service": "http_basic",
  "proof_traffic_id": "ID_OF_THE_REQUEST_WITH_THE_HEADER"
}
```

- `service` is `ssh`, `ftp`, `postgres`, `redis` or `http_basic`. `target` is the host or host:port. PostgreSQL may add `database`; Redis before version 6 has no user name.
- The server logs in three times: your credential, the same account with a random password, your credential again. The proof stands when both of yours are accepted and the random one is rejected. That is **one failed login on the account**: leave the claim out where a single failure locks it, and say so in the finding.
- A service that also accepts the random password is refuted with `accepts_any_password`. Report it as missing authentication instead, without a claim.
- Pick the class by where the credential came from: `default_credentials` for a vendor default, `weak_credentials` for one you guessed or cracked, `credential_reuse` for one found elsewhere that also works here.
- A web form, MySQL, SQL Server, RDP, SNMP and Telnet have no claim. Report without one: the command and its output in the evidence, and for a form the traffic IDs of a failed and of the successful login as traffic_refs.
- A Windows domain login does have a claim: `service` `ldap` for a bind the domain controller answers, or `smb` for a login over SMB (with `nt_hash` to pass a recovered hash instead of a password). The `playbook-ad-*` skills cover domain credentials end to end.
- The password in a claim is stored with the finding so that the check can be repeated. Do not put it in the summary as well.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
