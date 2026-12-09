# Agent Guidelines

## Stability
- DO NOT MAINTAIN LEGACY CODEPATHS. Passhkey has not released yet, so we should not keep legacy
  codepaths around, or support migration, when the persisted data is going to be frequently wiped
  anyway.
- Record a version on each persisted file or record, whichever is the unit of migration.
- Until the first release, keep all Passhkey-owned format versions at **1**, including persisted
  state, database schemas, wire protocols, socket IPC, and their versioned cryptographic labels.
