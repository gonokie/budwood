# The list of tested apps

`catalog.json` has the Android apps that were tested with budwood: where each is
from, its fingerprint, and who signs it. The budwood app fetches it from here,
and believes it only with the signature in `catalog.json.sig`. Both are made
elsewhere, so a change to them here is not taken.
