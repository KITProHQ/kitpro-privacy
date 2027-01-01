# Registry supply-chain threat model

Trust boundaries: public acquisition sources are untrusted; a maintainer reviews redistribution rights and provenance before generating a snapshot; a release signer authenticates a data-only manifest; self-hosted applications validate that manifest and the bounded payload before SQLite application. The private signing key is outside the app and repository.

The candidate rejects tampered manifests, untrusted keys, expired metadata, repeated or lower sequences, payload hash/size mismatch, malformed JSON, unsupported schema, non-HTTPS endpoints, cross-host payload URLs, redirects, private/reserved IPs, and local ID collisions. SQLite preview/apply and snapshots preserve local records and historical references. Changes to email or destination URLs revoke existing approved requests.

Residual risks: this is not independently reviewed TUF; endpoint configuration and trust-root file custody are operator responsibilities; the current code has no production root or signed artifact; a compromised authorized key can publish inaccurate factual data; source websites and rights links can change after qualification; clicking a link leaves the local application. No automatic broker lookup should be inferred from a directory entry. Production root establishment and release distribution remain blocked pending founder approval.
