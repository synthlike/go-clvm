# Vendored clvm_rs test vectors

`op-tests/` is copied unmodified from
[Chia-Network/clvm_rs](https://github.com/Chia-Network/clvm_rs) at commit
`6bffae11e26833582447c2378c5c4dbaff48574e`, under the Apache License 2.0
(see `LICENSE` in this directory, copyright Chia Network Inc.).

`run_program_cases.json` is the `TEST_CASES` table from `src/run_program.rs`
at the same commit, extracted mechanically (program, arguments, flags,
expected result or error text, and exact cost).
