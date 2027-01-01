# Third-party notices

Application source code and bundled registry data are licensed separately.

## Upstream code (`engine/fuck_data_brokers`)

The engineering checkout of `engine/fuck_data_brokers` is an unmodified copy of [gary23w/f-ck_data_brokers](https://github.com/gary23w/f-ck_data_brokers) at commit `26930d3a5a6e4f106cdb40789b8dee218d26d287` (retrieved 2026-12-16). The public package retains its MIT-licensed code but excludes `engine/fuck_data_brokers/data/` because dataset redistribution rights were not established. Copyright © 2026 The fuck_data_brokers contributors. The full code license is in [`engine/LICENSE`](engine/LICENSE); its policy and original README are retained in `engine/`.

## Application code and dependencies

KITPro Privacy's backend adapter, API, database, and UI are new work licensed under the [MIT License](LICENSE) at the repository root. Python and npm dependencies retain their respective licenses. The release CycloneDX 1.5 inventories in `docs/release/` list the resolved `linux/amd64` Python packages (Docker Python 3.12 and native Python 3.13), npm dependencies, registry data, and bundled assets.

## Starter Broker Registry (`registry/kitpro-broker-registry-v1.json`)

Published `v0.1.0-alpha.1` preloaded zero broker contacts. `v0.1.0-alpha.2` bundles a separate KITPro starter registry (`revision: 2026-12-23.1`, SHA-256 `3e404bc53bb9d5ac44ce067ab2c40d559fc2bbc3c798909d3c38731ae5395a17`) derived in part from:

- **Source:** **Opt Out Rights Foundation broker directory** (`OptOutRights/broker-directory`), commit [`144139007e98ba9baaca4d01e745333958ccd326`](https://github.com/OptOutRights/broker-directory/tree/144139007e98ba9baaca4d01e745333958ccd326)
- **License:** [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)
- **Changes made by KITPro:** Selected, normalized, deduplicated, categorized, and corroborated rows against official registration records. Each registry entry records its source row number, snapshot digest, and reference URL.
- **Corroboration boundary:** California Privacy Protection Agency (CPPA) 2025/2026 registration data was consulted strictly for factual reference-only domain and channel corroboration; the raw CPPA CSV is **not** redistributed.
- **Excluded dataset:** The prior upstream `f-ck_data_brokers` dataset (`engine/fuck_data_brokers/data/`) remains excluded from public distribution.

Registry entries identify possible contact methods — not proof that a broker holds your data, not a guarantee that a contact method remains active, and not automated lookup support.

## Bundled self-hosted fonts

All fonts in `frontend/public/fonts/` are served locally with zero external requests. Complete copyright notices and license texts are retained in `frontend/public/fonts/licenses/`:

- **`Noto Serif`** (Regular, Medium, Bold — Copyright 2022 The Noto Project Authors): **SIL Open Font License 1.1** (`frontend/public/fonts/licenses/NotoSerif-OFL.txt`)
- **`Noto Sans`** (Regular, Medium, Bold): **Apache License 2.0** (`frontend/public/fonts/licenses/NotoSans-Apache-2.0.txt`)
- **`JetBrains Mono`** (Regular, Bold): **SIL Open Font License 1.1** (`frontend/public/fonts/licenses/JetBrainsMono-OFL.txt`)
- **`Archivo`** (retained variable font): **SIL Open Font License 1.1** (`frontend/public/fonts/licenses/Archivo-OFL.txt`)
