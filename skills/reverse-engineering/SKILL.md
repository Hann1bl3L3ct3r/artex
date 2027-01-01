---
name: reverse-engineering
description: "Authorized reverse engineering of binaries and packages: native executables, mobile apps, WASM, Electron and minified JS bundles, firmware, and protocol or serialization recovery. Use to understand closed artifacts, recover behavior, find embedded secrets, or diff a patch, in an isolated lab."
---

# Reverse Engineering and Binary Analysis

Authorized testing only. Operate strictly inside ARTEX scope: the platform target gate,
intercept approvals and the egress proxy are authoritative, and a platform authorization denial
is never bypassed with another spelling, alias, proxy, or entry point. You may only analyze
artifacts the engagement authorizes.

ARTEX has no dedicated RE tool in this build. This is a structured workflow; heavier tools
(disassemblers, decompilers, debuggers) run where they are available on the host. Guard every
tool that is not in the image with a `command -v` check before first use, and describe the step
when a tool is absent.

IMPORTANT: NEVER run an untrusted target outside an isolated lab. Static analysis first. Before
executing anything, run decoy_check on the artifact and watch for traps, anti-analysis stubs,
and sacrificial payloads; untrusted binaries can fight back.

## Phase 0 - Triage and isolation

- Put the artifact in its own empty directory; pass its path as an argument, never run an
  interpreter or build tool from inside that directory.
- Identify the format before anything else:

      command -v file >/dev/null && file ./target
      strings -n 8 ./target | rg -i "version|http|key|token|BEGIN|password" | head

- Run secret_scan over extracted/readable content for embedded secrets, and decoy_check for
  traps. Record findings with record_fact.

## Phase 1 - Native binaries (ELF / PE / Mach-O)

Static survey, each heavier tool behind a guard:

    command -v readelf >/dev/null && readelf -h -d -l ./target
    command -v nm      >/dev/null && nm -D ./target
    command -v objdump >/dev/null && objdump -d ./target | head -n 200

- Imports/exports, dynamic dependencies, RELRO/NX/PIE/canary posture.
- For deeper work, load into a disassembler/decompiler where present
  (`command -v radare2`, `command -v gdb` for controlled dynamic analysis in the lab; a
  decompiler such as Ghidra or IDA where the operator has one wired in) to decompile
  functions and follow cross-references.

## Phase 2 - Mobile packages (APK / IPA)

An APK or IPA is a ZIP:

    mkdir apk_out && unzip -q ./target.apk -d apk_out

- APK: inspect AndroidManifest (permissions, exported components, intent filters), resources,
  and `strings` over the native libs under lib/; look for hardcoded endpoints, keys, and debug
  flags. Smali/DEX decompilation runs where a decompiler is present (guard it).
- IPA: inspect Info.plist, embedded provisioning, frameworks, and `strings` over the Mach-O.
- Record exported surface and any embedded secret (route to secret_scan).

## Phase 3 - WASM, Electron, and minified JS

- WASM: disassemble to the text format where a wasm toolchain is present (guard with
  `command -v`); otherwise `strings` and structural inspection of imports/exports.
- Electron: the app is usually an asar archive of JS; extract it, then treat it as the JS case.
- Minified / bundled JS: pull large bundles that crossed the wire from the traffic store with
  traffic_search then traffic_blob, beautify, and grep:

      rg -n "api[_-]?key|secret|token|https?://|eval\(|new Function|auth" ./bundle.js

  Recover route tables, hidden endpoints, feature flags, and client-side secrets. Map any live
  endpoint you recover to the running target only within scope.

## Phase 4 - Firmware

    command -v binwalk >/dev/null && binwalk -e ./firmware.bin

- Carve the filesystem, enumerate binaries and config, pull credentials and keys (secret_scan),
  and map services. Treat extracted content as untrusted (own empty directory, argument paths).

## Phase 5 - Protocol and serialization recovery

- Identify custom wire formats and serialization from captured traffic (traffic_search /
  traffic_get / traffic_blob) and from the binary's parsing routines.
- Reconstruct message structure, field types, and state machine; note encryption/encoding
  layers and where keys come from. Use encode_payload / hash_identify / jwt_token to classify
  encodings, hashes, and tokens you recover.

## Phase 6 - Behavior tracing and patch diffing

- Behavior tracing: in the isolated lab only, run under a debugger / syscall trace to observe
  file, network, and process behavior; correlate with the static map. Record observed IOCs.
- Patch diffing: compare two versions to locate a fix - diff symbol tables, strings, and
  changed functions to isolate the modified code path and infer the vulnerability the patch
  closes. `git` diff works when you have source revisions; binary diffing runs in the
  disassembler.

## What is not this

- Not source review of a repo you already have - use code-audit for that.
- Not running untrusted samples outside isolation, ever.
- Not a substitute for runtime confirmation of a web bug - if RE reveals a reachable web class
  on a live in-scope instance, confirm it through the matching web playbook.

## Reporting and verification

Report every finding through the finding workflow (record_fact, then report_finding) with
verbatim evidence: the tool invocation, the relevant disassembly/strings/decompiled snippet,
offsets, and the recovered structure or behavior, and bind captured traffic where HTTP was
involved. Reverse-engineering results have no server-side oracle in this build: state plainly
that verification is not possible here, and that the proof is the recorded analysis, commands,
and outputs, not a verifier claim. Do not fabricate a claim for a class the verifier does not
cover. Where a recovered issue falls into a provable class reachable on a running instance, hand
it to the matching playbook and end in that playbook's claim instead.
