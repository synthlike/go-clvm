# Vendored clvm (Python) fixtures

Copied unmodified from [Chia-Network/clvm](https://github.com/Chia-Network/clvm)
`tests/` at commit `573d9b8abd0a285d3da9aed9de2767b8040693a5`, under the
Apache License 2.0 (see `LICENSE` in this directory, copyright Chia Network
Inc.):

- `generator.bin.gz`: a 121,543-byte block generator in plain serialization,
  used by the serialization tests.
- `brun/`, `edge-cases/`, `unknown-op/`: brun command-line fixtures (a command
  followed by its expected output), run by `internal/brun/brun_test.go`.
