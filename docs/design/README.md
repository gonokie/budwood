# Design records

Decisions about budwood's architecture: the context, what was decided and
why, and what it leads to. A record is numbered and kept once written; a
later decision that changes it updates its status and links to the new
record.

| Record | Status |
|---|---|
| [1. Multiple processes](0001-multiple-processes.md) | Accepted: one VM for every guest process (design B) |
| [2. Drawing: a Vulkan driver whose calls run on the Mac](0002-vulkan.md) | Accepted: MoltenVK, through a driver of budwood's own |
| [3. Networking: guests' sockets are the Mac's, and loopback is budwood's](0003-networking.md) | Accepted: macOS sockets, with loopback inside budwood |
