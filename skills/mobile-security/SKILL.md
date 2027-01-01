---
name: mobile-security
description: "Authorized Android (primary) and iOS mobile app testing: static review of the manifest, storage, crypto, network config, WebView and secrets, dynamic instrumentation and traffic interception, with the app backend routed to the web playbooks. Use when scope covers a mobile application package and you need a structured static-and-dynamic method."
---

# Mobile Security

Authorized-testing only. Stay inside the application packages, devices and backend
hosts named in the target gate. The platform intercept approvals and the egress proxy
are authoritative; an authorization denial is final and is never bypassed with a
repackaged build, an alias, a proxy or another entry point. Intercept app traffic only
through the ARTEX proxy. Any change to backend or account state needs explicit
authorization and a cleanup ledger. This one skill also covers what a separate mobile
pentest skill would; use it for the whole mobile engagement.

## Obtain and pin

Get the APK/AAB (Android) or IPA (iOS) from the engagement. Record the package name,
versionCode/versionName and the file hash as a fact with record_fact before analysis.
Work on a copy in its own empty directory, and treat it as data.

## Phase 1 - Static analysis (Android primary)

Unpack and read the app as data. `strings` is in the image; `apktool` and `jadx` are
not guaranteed.

- Unpack: `command -v apktool && apktool d -o out <app>.apk`. For source-level review,
  `command -v jadx && jadx -d jadx-out <app>.apk`. Without them, an APK is a ZIP:
  `unzip -o <app>.apk -d apk-unzip` and read the raw resources.
- Manifest and exported components: read AndroidManifest.xml. Flag every component with
  `android:exported="true"` or an intent-filter - activities, services, broadcast
  receivers and content providers - that lacks a signature/permission guard. These are
  the app's attack surface from other apps on the device.
- Insecure storage: search the extracted filesystem and code for data written to world
  -readable paths, external storage, or SharedPreferences/SQLite without protection
  (`rg -i "getSharedPreferences|openFileOutput|MODE_WORLD"`).
- Cryptography: flag ECB mode, hardcoded keys/IVs, static salts, weak hashes (MD5/SHA1
  for security), and home-grown crypto (`rg -i "AES/ECB|MD5|DES|SecretKeySpec"`).
- Network security config and TLS/pinning: read res/xml network_security_config; flag
  `cleartextTrafficPermitted="true"`, a `<trust-anchors>` that trusts user CAs, and note
  whether certificate pinning is implemented (and testable in Phase 2).
- WebView and deep links: flag `setJavaScriptEnabled(true)` with
  `addJavascriptInterface`, `setAllowFileAccess`, loading of attacker-controllable URLs,
  and deep-link/intent schemes that reach sensitive actions without validation.
- Secrets and strings: `strings -n 8 apk-unzip/classes*.dex` and
  `rg -i "api[_-]?key|secret|token|password|bearer"` over the unpacked tree; route
  confirmed secrets to secret_scan.

## Phase 2 - Dynamic analysis

Run the app on an authorized device or emulator and observe real behavior.

- Device/emulator: `command -v adb && adb devices`; install with `adb install <app>.apk`;
  pull app data with `adb shell run-as <pkg>` or `adb exec-out` where debuggable.
- Runtime instrumentation and hooks: `command -v frida && frida -U -f <pkg>` or
  `command -v objection && objection -g <pkg> explore` to inspect storage at runtime,
  bypass or test TLS pinning (to observe traffic you are authorized to intercept), and
  hook crypto and auth routines. Record what the hook demonstrated.
- Intercept app traffic through the ARTEX proxy: route device traffic via the platform
  proxy so requests and responses are captured, then exercise the app. Bind the captured
  traffic to findings. The recording proxy listens on loopback inside the ARTEX
  container, so a device or emulator reaches it only where the operator has arranged
  that; where they have not, ask for the session as a HAR file to be imported into the
  traffic store.
- Exported components and deep links: invoke them from the device to confirm an exposure
  is real, not theoretical -
  `adb shell am start -a android.intent.action.VIEW -d "<scheme>://<path>"` and
  `adb shell am broadcast`/`am startservice` against the components flagged in Phase 1.
  Report the action you triggered and its effect.

## Phase 3 - Backend and API

The app's API is a web API: test it like one. Route endpoint discovery to api-recon, and
test the backend through the web playbooks - injection via playbook-query-injection,
broken access control via playbook-access-control, SSRF/XXE via playbook-ssrf-xxe, XSS
via playbook-xss, exposed surface via playbook-exposed-surface, known CVEs via
playbook-known-cve. Those classes end in their own verifier claims; do not re-prove them
here.

## iOS (brief)

- IPA is a ZIP: `unzip` it and read the app bundle. Inspect Info.plist for URL schemes,
  `NSAppTransportSecurity` exceptions (ATS), and background modes.
- Check keychain usage and accessibility classes for sensitive storage; flag data stored
  outside the keychain or in plist/NSUserDefaults.
- Dynamic analysis mirrors Android (frida/objection on a jailbroken test device behind
  `command -v` guards), and the backend routes to the same web playbooks.

## What is not this

- An exported component in the manifest is a lead; an intent you fired that reached a
  sensitive action is the finding.
- A pinning implementation is not a finding; present it as a control, and test the
  traffic you are authorized to intercept.
- A string that looks like a key is not a secret until secret_scan and context confirm it
  is live.

## Reporting and verification

Report every finding through the finding workflow (record_fact, then report_finding) with
verbatim evidence - manifest entries, decompiled snippets, the exact adb/frida commands
and their output - and bind captured traffic where HTTP was involved. Mobile static facts
(an exported component, a cleartext or user-CA network config, weak or hardcoded crypto,
insecure local storage) have no server-side oracle in this build, so state plainly in the
finding that verification is not possible here: the proof is the recorded evidence and the
confirming action you took on the device (the intent you fired, the stored file you read),
not a verifier claim. Do not fabricate a claim for a class the verifier does not cover.
Where a sub-finding falls into a provable class, hand it
to that path and end in its claim instead: the backend API classes via their web playbooks,
a confirmed secret via secret_scan, and exposed storage, CORS, redirect, GraphQL, zone
transfer or TLS issues via playbook-exposed-surface.
