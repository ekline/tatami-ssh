# SSH composite public examples

Source: Damien Miller, [draft-ietf-sshm-composite-sigs-04](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.txt), December 2026, “Example keys and signatures”, under each algorithm heading. Copyright (c) 2026 IETF Trust and the persons identified as the document authors. See the draft's copyright notice and [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info).

The files are binary, not OpenSSH text, base64, or SSHSIG envelopes. Only the public key and signature hex columns were decoded, checking consecutive offsets. Each is the complete two-string SSH blob (§§4.1.3 and 4.2.2.3), without an additional length prefix.

| Algorithm | Public key | Signature |
| --- | --- | --- |
| `ssh-mldsa44-ed25519` | `ssh-mldsa44-ed25519.pub` (1371 bytes) | `ssh-mldsa44-ed25519.sig` (2511 bytes) |
| `ssh-mldsa87-p384` | `ssh-mldsa87-p384.pub` (2717 bytes) | `ssh-mldsa87-p384.sig` (4755 bytes) |

`message.bin` is the identical 42-byte ASCII message quoted for both signatures, without quotation marks or newline. Neither P-384 integer in the example needs a sign pad; the 4757-byte maximum is tested separately with synthetic structural inputs.
