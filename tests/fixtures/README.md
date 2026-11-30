# Fixtures

Fixture drive trees are **generated at runtime** by `tests/helpers.py` using
`tempfile.TemporaryDirectory`. They are intentionally not committed:

- `C_mock` — active project, `venv`, `node_modules`, `.git`, `.ssh`, `AppData`, a fake
  `Windows` tree, duplicate download, and a junction back into the active project.
- `D_mock` — canonical archive duplicate and a second active project.
- `E_mock` — old backup duplicate, zero-byte file, stale notes, and `_QUARANTINE`.

The temp parent is `.runtime/test-tmp/` rather than the OS temp directory because the
default Windows temp path lives under `AppData`, which the guardrail correctly blocks.
`.runtime/` is gitignored, and each fixture root is removed after the test.
