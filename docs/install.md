# Install

This is about `budwood`, the command. The budwood app is
[not released yet](../README.md#two-ways-to-use-it).

On an Apple silicon Mac, with [Homebrew](https://brew.sh):

```
brew install gonokie/tap/budwood
```

The formula builds budwood from source and signs it with the
hypervisor entitlement. Each [release](https://github.com/gonokie/budwood/releases)
also has a signed binary for `aarch64-apple-darwin`, a SHA-256 checksum, and
a build provenance attestation:

```
gh attestation verify budwood-*-aarch64-apple-darwin.tar.gz --repo gonokie/budwood
```

The binary is signed ad hoc, not notarized. Download it with `curl` or
`gh release download`: macOS blocks a copy downloaded in a browser. To build
from source, see [Development](development.md).

To run Android, [set it up](android.md#build-an-android-root) next. That needs a
budwood built from `main`, as the latest release cannot do it yet.
