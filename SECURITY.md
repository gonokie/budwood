# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://github.com/gonokie/budwood/security/advisories/new),
and not in a public issue, discussion or pull request. Include what you ran
(the program, or a minimal guest that shows the problem), what happened, and
what you expected.

budwood is maintained by one person, on a best-effort basis. You can expect
an acknowledgement within a week. Fixes are developed in a private fork of
the advisory and published with it; reporters are credited unless they ask
not to be.

## Supported versions

budwood is in beta: only the latest `main` is supported, and not older releases.

## The isolation model

budwood runs a Linux program in a Hypervisor.framework VM of its own, but
**the VM is not a sandbox**. The program's system calls are carried out by
budwood, as a normal macOS process, with your user's permissions:

- The guest sees the host file system under `--root`. With the default,
  `--root /`, it can read and write everything you can.
- `--root` keeps paths inside a directory for programs that follow the
  rules. It is not yet a security boundary (see
  [#38](https://github.com/gonokie/budwood/issues/38)).
- Unix sockets and files the guest creates are real host files.
- With an Android root, the guest can use the Mac's network, and its local
  network, unless `--no-network` is given. It cannot reach the Mac's own
  services. Without an Android root it has none, unless `--network` is given.

Run programs you do not trust only inside a sandbox of their own, such as a
separate macOS user or a virtual machine.

## What counts as a vulnerability

- A guest program reaching host files outside `--root`, other than through
  the documented passthrough devices (`/dev/null`, `/dev/zero`,
  `/dev/random`, `/dev/urandom`).
- A guest program corrupting budwood's own memory, running code in the
  budwood process, or reading memory that is not its own: guest RAM of
  another run, budwood's heap, or host pages outside its mappings.
- A guest program changing host state that its system calls do not allow:
  file permissions, ownership, or other processes.
- Weaknesses in how budwood uses Hypervisor.framework: guest-controlled
  mappings, registers or exits that reach host memory.
- Compromise of the build or release: the CI workflows, or a dependency.

These are bugs, not vulnerabilities. Please report them as ordinary issues:

- A guest program using what the isolation model above allows, such as
  reading your files under the default `--root /`.
- A guest program crashing, hanging or exhausting memory in its own run.
  This is a denial of service only to itself. Report it as a bug if
  budwood should have failed more gracefully.
- Differences from Linux behaviour that do not cross the boundaries above.
