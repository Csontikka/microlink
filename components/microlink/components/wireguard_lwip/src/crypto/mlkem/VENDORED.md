# mlkem-native, vendored

- Source: https://github.com/pq-code-package/mlkem-native, tag `v2.1.0` (commit `4d69d6b`).
- Taken: `mlkem/` as is (`mlkem_native.c`, `mlkem_native.h`, `mlkem_native_config.h`, `src/`, `LICENSE`, `README.md`).
- Removed: the assembly backends (`src/native`, `src/fips202/native`, `mlkem_native_asm.S`). The build sets `MLK_CONFIG_NO_ASM`.
- Not modified. The configuration is outside this directory, in `../../wg_mlkem_config.h`; the only
  translation unit is `../../wg_kem.c`.
- Tests: `test/host` (`make test`) checks the key generation, encapsulation and decapsulation against
  the expected test vectors of the same tag.

To update: replace the files above from the new tag, copy its `test/test_vectors/expected_test_vectors.h`
to `test/host/mlkem_expected_test_vectors.h`, run `make test`.
