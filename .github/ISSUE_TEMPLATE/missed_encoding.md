---
name: Missed encoding or false positive
about: A token that got through in some encoding, or a clean request that was denied
labels: detection
---

**Missed, or false positive?**

**The transform** (for example: base32, gzip then base64, a hex dump with offsets):

**Which real tool produces it** (a command an agent could plausibly run):

**Example** with a made-up token:

**Passes enabled:**

A pull request that adds the case to `bench/corpus.py` is the best form of this report.
