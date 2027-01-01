# Import broker records locally

Published alpha.1 starts with **zero** bundled broker contacts. The unpublished alpha.2 candidate bundles 316 independently sourced organizations. A directory entry is a lead, not proof that an organization holds your data. The operator is responsible for obtaining and using imported data lawfully, checking provenance and current contact details, and deciding whether to disclose information. Official signed updates remain disabled until KITPro establishes an approved signing root and distribution endpoint.

Open **Broker Directory → Registry management → Preview JSON file**. Review the listed changes and possible duplicate names, then apply explicitly. Imports use stable IDs and retain request history. The latest applied import can be rolled back. The importer validates required fields, URL syntax, email syntax, jurisdiction keys, duplicate IDs, and duplicate-like names. It will not silently overwrite a changed registry between preview and apply. See the [synthetic example](../../examples/registry-synthetic.json) for the format; its `.invalid` contact is not a real broker.

Top-level fields:

| Field | Meaning |
| --- | --- |
| `source_name` | Human-readable provenance label |
| `source_url` | Original source URL, if one exists |
| `revision` | Date, release, or source revision used for review |
| `brokers` | Array of records; each has a stable lowercase-hyphen `id` and `name` |

Each record may include `email`, `website`, `rights_url`, `delete_url`, `export_url`, `source`, `coverage` (jurisdiction keys), `request_subject`, and a `metadata` object for source attribution. Omit fields you have not verified; do not invent contacts or lookup capability. Use `coverage: []` when no jurisdiction restriction has been documented. Preview duplicate-like names and accept them only after review. A local import cannot replace an official registry record. A contact without a usable email or form URL cannot support a removal request. Store your source notes outside public issue reports, and never upload real profile data in an import file.
