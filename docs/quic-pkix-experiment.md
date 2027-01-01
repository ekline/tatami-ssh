# PKIX server authentication and session binding for SSH over QUIC

**Proposed experiment · 30 December 2026.** [Round 8B](quic-bootstrap.md#5-round-8b-session-binding-review) remains the raw-public-key (RPK) control. P-04 stays open. The [implementation stop](quic-bootstrap.md#receiver-transitions) at binding inputs ready remains in force. This note proposes tests for later review. It changes no default or wire assignment. Follow the [9E review gates](quic-bootstrap.md#binding-review-plan); use synthetic vectors until approval and only a test label for live exporter comparisons.

## What we should test

Test a private-CA server certificate with the **regular TLS 1.3 exporter**. Keep the verified server identity, the connection’s SSH session identifier (SID), and the authenticated SSH user as three independent results. An exporter cannot tell the server whether a client checked the intended name or used a particular trust store.

1. **Select one profile before connecting.** Use separate test endpoint configurations. Offer one distinct, versioned experimental ALPN for the PKIX trial. Require the selected ALPN and the expected TLS credential type together. Leave `tatami-ssh/0` and the entire RPK v0 vector unchanged. Do not reuse the diagnostic ALPN or infer the profile from SNI, port, or the shape of peer bytes.
2. **Require the correct TLS credential.** In the RPK control, require explicit `RawPublicKey` negotiation. For the PKIX trial use X.509 only. X.509 is the default TLS credential type, so an omitted certificate-type extension can be correct here. Require a valid chain and proof of possession. A certificate fingerprint pin by itself does not test PKIX. Never retry a failed trust check with another profile, trust store, address-derived name, or transport.
3. **Validate the intended service.** Fix the DNS or IP reference identity independently of the presented certificate, before resolution. Initially use the same reference name for verification and normal TLS routing. Test IP address identities against IP address SANs. A routing override must never silently change the verification target. For now reject configurations that need independent SNI and verification names until the adapter can enforce both. Test path, validity period, server purpose, and name. Record exactly which revocation checks ran.
4. **Wait for authentication.** Start with full handshakes, no early data, no resumption, and no TLS client authentication. Each endpoint must have sent its Finished and verified the peer’s. The client checks selected ALPN and server trust before sending SSH data. The server checks selected ALPN and verifies client Finished before processing SSH. See [RFC 9001 §4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1). An offered protocol, early handshake metadata, or QUIC address validation is insufficient.

[QUIC protocol negotiation](https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1) authenticates the selected application protocol. [TLS credential type](https://www.rfc-editor.org/rfc/rfc7250.html#section-4) determines the presentation. Local policy decides trust under [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) and [RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6). A shared ALPN with a credential-type discriminator is a later alternative if both sides can reliably enforce the same mapping. A context tag alone cannot negotiate it.

## Which bytes belong in the exporter context?

For the first comparison use an Ed25519 test leaf and the canonical SSH public-key blob from its authenticated SubjectPublicKeyInfo (SPKI). This gives a direct comparison with RPK v0. Ed25519 is a disposable interoperability fixture here. The production key policy remains open. Evaluate larger credentials, chain limits, and post-quantum provider support separately from this control.

**Also test a smaller context without a repeated key.** In a full certificate handshake the [regular exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) already depends on the [transcript through server Finished](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1), including the transmitted credential and CertificateVerify. Prefer this simpler option for general PKIX if review identifies no requirement for an explicit SSH key field. It avoids making each future TLS key type depend on a canonical SSH encoding. Retain verified credential metadata separately for policy, auditing, and any later agent proof.

| Trial | Inputs in order, each encoded as one SSH string | What it tests |
|---|---|---|
| RPK control | Selected ALPN, exact `V_C`, exact `V_S`, canonical `K_S` | Reproduce §5 unchanged, including the existing label. |
| PKIX with key | PKIX trial ALPN, exact `V_C`, exact `V_S`, SSH blob of the actual leaf key | Test the existing SSH representation with certificate validation. Reject ambiguous or unsupported mappings. |
| PKIX without repeated key | PKIX trial ALPN, exact `V_C`, exact `V_S` | Test a binding independent of converting the leaf key to SSH format. |

Give incompatible PKIX trials distinct private [experimental labels](https://www.rfc-editor.org/rfc/rfc5705.html#section-4) and distinct versioned ALPNs if exercised on the wire. For offline comparisons, vary one input at a time on a fixed synthetic fixture. The profile-specific ALPN already distinguishes these trials. Keep actual names and registrations open.

Use exact validated identification payloads in client/server order, including spaces and comments, excluding CRLF and record framing. Each field has a four-octet big-endian byte count. Pass the concatenation directly, with no outer wrapper or prehash. For these comparison fixtures request 32 octets from the provider, not a universal SID length. Never use the early exporter or repurpose the fixed [RFC 9266 channel binding](https://www.rfc-editor.org/rfc/rfc9266.html#section-2).

If a repeated TLS key proves necessary without an SSH mapping, compare the exact leaf SPKI DER. Define accepted parameters and extraction before testing. Repeating the entire leaf DER adds certificate-instance coupling. Neither construction binds a particular name among several SANs. Never serialize the locally built chain, trust anchors, local aliases, or current path. If two services sharing one certificate need distinct authorization, specify how both ends agree on a service identifier before adding it to the context.

## What Tatami can already demonstrate

Source baseline [df3bc16](https://github.com/ekline/tatami-ssh/tree/df3bc16da0d8cfcaa75a9f4a7666189db90f2210). Paths below are relative to [the QUIC crate](../crates/tatami_ssh_quic/). The lockfile selects quinn-proto 0.11.18 and rustls 0.23.45. The diagnostic uses the ring provider.

| Evidence in the repository | Boundary or missing work |
|---|---|
| `tests/inmem_handshake.rs::root_certificate_trust_verifies_an_issued_certificate` uses `TestRoot`, an issued Ed25519 leaf, and `ClientTrust::RootCertificate`. It checks success, wrong name, and unknown issuer. | Reuse this fixture. The current verifier in `src/diag/tls.rs` uses a single explicit root. It configures no revocation data. The separate certificate pin verifier does not check the reference name. |
| `tests/exporter.rs` compares both endpoints with a pinned certificate. `tests/rpk.rs` checks two-sided export with a raw key and inspects the client’s `peer_identity()` in both modes. | Combine issued-leaf validation with two-sided export in `src/diag/inmem.rs::raw_handshake`. Its result retains both connections. No SSH SID or QUIC login has been demonstrated. |
| On the client, rustls-backed `peer_identity()` yields certificate DER entries or one raw SPKI. On the server, `server_crypto` installs a single `CertifiedKey`. | For the key trial, extract the SPKI from the verified leaf using a bounded parser. On the server retain the actual configured leaf for that connection. Server-side peer identity cannot supply its own leaf. Multi-key selection later needs connection-specific selection evidence. |
| `src/diag/client.rs` probes after `Connected` and discards the output. `src/diag/server.rs` closes on `Connected`. `src/diag/mod.rs` grants zero streams. | Keep both diagnostics unchanged. Use the existing in-memory test seam first. A later application driver needs control-stream credit, identification exchange, and a handoff that preserves the live transport on each side. |

## Round 9E results

**31 December 2026.** Stages 1 and 2 below are complete; stages 3 and 4 wait for P-04. The [profile table and recommendation](quic-bootstrap.md#6-round-9e-results) prefer the context **without** a repeated key.

| Case ([`tls_profiles.rs`](../crates/tatami_ssh_quic/tests/tls_profiles.rs)) | Result |
|---|---|
| Issued leaf with matching DNS, IPv4 or IPv6 name | Completed, exporters agree |
| Wrong DNS or IP name; DNS leaf for an IP name and the reverse | Refused: name |
| Unknown issuer; another root with the **same** subject name | Refused: issuer; signature |
| Expired; not yet valid; client-only purpose | Refused: each for its own reason |
| Raw key where X.509 is required, and the reverse, same ALPN | Refused before identity acceptance |
| Correct credential, another profile's ALPN | Refused: `no_application_protocol` |
| Expired leaf for another name, exact certificate pin | **Completed**: a pin is not chain validation |

No refusal was retried or sent application data. The same key in both credential forms converts to one SSH blob. Revocation was not checked, no public root was used, and leaves were Ed25519 without intermediates. Larger keys and chains are untested.

## Evidence required at each stage

1. **Existing provider, no SSH data.** Exercise the issued-leaf fixture through the raw handshake harness. Require both sides to finish and select the intended ALPN. Compare regular exporter outputs in memory using a test-only label and fixed context. Fail on wrong name, unknown issuer, expiry, unsuitable purpose, wrong credential mode, and protocol mismatch. Use separate fixtures to isolate mode failure from ALPN failure. This establishes provider feasibility only.
2. **Offline inputs.** Preserve the existing RPK vector. Prepare independent public synthetic vectors for both PKIX trials. Verify encoded lengths, ordering, exact identification bytes, and separation by label and context. Compare the same public key in the two credential forms. Separate connections naturally produce different values, so that difference alone cannot establish profile separation.
3. **After P-04 review.** With a live SSH control stream, derive once on each peer after fixing and validating both identifications. Provide a distinct QUIC origin to the portable authentication engine. Pass raw SID bytes only. Fail the connection on missing inputs, ambiguous required conversion, or exporter failure. The [SSH public-key signature](https://www.rfc-editor.org/rfc/rfc4252.html#section-7) covers the length-prefixed SID. The userauth request omits the SID itself. The server verifies using its own SID. Require successful caller-signed login, then ordinary disposable-agent login. Require the server’s SSH userauth success for the signed request. A mismatched SID must fail. Trust failure must produce zero key offers and signer calls.
4. **Continuity.** Keep the SID across streams, migration, NAT rebinding, and key updates. Reconnect with unchanged credentials, renewal under the same key, and renewal under a new key. Require fresh SIDs and refusal of the previous signature on every reconnect. The current issued-leaf helper creates a new key on each call. Same-key renewal needs a fixture that deliberately reuses the disposable leaf key.
5. **Report evidence.** Record pass/fail without live SIDs, exporter bytes, signing inputs, or frames. Distinguish verified behavior, unsupported features, and untested cases. Record provider and peer versions, negotiated TLS group, server signature, chain algorithms, SSH user scheme, and agent result separately. Mark unverifiable fields unknown. Add measured results to [Appendix A.2](ssh-over-quic-draft-00.md#a2-implementation-experience) only after the experiments.

## Questions for maintainers

- **Trust policy.** Which private or public roots, purposes, wildcard rules, revocation sources, and missing-status behavior should be permitted? Define how administrative denies and host-wide revocations apply across certificate and raw-key mappings before enabling mixed deployments. Keep any unmappable mandatory constraint fail-closed.
- **Service identity and confirmation.** Does a shared multi-name certificate require explicit service binding? Is proof of SID agreement needed before a method without a session-bound signature? Service acceptance alone provides no such proof.
- **Agent restrictions.** A TLS CertificateVerify signature does not supply the SSH host signature over the SID used by [destination-restricted agents](quic-bootstrap.md#agent-compatibility-question). Test actual signing authorization separately. Never relax restrictions or assume a TLS key can also sign SSH data.
- **Broader X.509 use.** Track [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187.html) as a separate interoperability study for native SSH host and user certificates. Preserve the original SSH exchange hash on conventional TCP. Assess peer support, modern algorithm policy, and explicit certificate-to-account authorization. OpenSSH certificates, native X.509 SSH keys, and TLS certificates have separate encodings and trust rules. TLS client certificates cannot implicitly authorize an SSH account. Defer TLS over TCP, resumption, and early data to independent reviews.
