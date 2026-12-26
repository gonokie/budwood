# Install

## The app

Download `budwood-VERSION.zip` from the
[latest release](https://github.com/gonokie/budwood/releases/latest), unpack it,
move budwood to Applications, and open it. Apple has checked it for malicious
software, so macOS lets you open it. `shasum -a 256 -c budwood-VERSION.zip.sha256`
checks the download.

It needs a Mac with Apple silicon and macOS 15 or newer, and 5 GB free to set
Android up.

## The command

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

To run Android, [set it up](android.md#build-an-android-root) next.
