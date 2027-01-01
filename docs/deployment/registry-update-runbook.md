# Registry update operations (candidate; not enabled)

Alpha.2 bundles `registry/kitpro-broker-registry-v1.json` and works offline. The signed update client is disabled without `KITPRO_REGISTRY_TRUST_ROOT_FILE` and `KITPRO_REGISTRY_UPDATE_URL`. Do not set either in a production deployment until key custody and endpoint ownership are approved and independently reviewed. There is no production signed registry feed enabled in `v0.1.0-alpha.2`.

For an isolated synthetic-key test, keep the root JSON in a private absolute path outside Git, configure a same-origin HTTPS static manifest and data-only registry payload, then enable checks in Registry management. The client validates signatures, expiry, monotonic sequence, size, SHA-256, schema, and record eligibility before applying the snapshot. It records update history and any bounded error. A failed update retains the current registry. Rollback restores the latest applied snapshot but preserves the signed sequence floor. A future corrected update must use a higher sequence. Back up the encrypted application database before any real upgrade.

After an authorized production root is established, operators should monitor expiry, link freshness, duplicate review, and correction reports. Rotate keys with both old and new threshold signatures, and distribute a replacement root through an authorized software release. If a key is compromised, stop publication and prepare a revocation/rotation release; do not silently trust unsigned manifests or replace versioned assets.

Production signing root and official update endpoint remain absent and disabled by default in `v0.1.0-alpha.2`.
