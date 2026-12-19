# Contributing

Thanks for helping out!

- Open an issue first for larger changes so we can agree on the approach.
- Keep pull requests focused; add or update tests for behaviour changes.
- Before pushing, run:

  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test
  ```

- Never commit secrets, private keys, certificates, real endpoint lists or internal host
  names. Use `example.com` and documentation IP ranges (192.0.2.0/24, 2001:db8::/32) in
  examples. CI runs a secret scan on every push.
- Keep the `iroh-relay` / `iroh` versions in step with the iroh line Veasna clients use, so
  the relay stays wire-compatible.

By contributing you agree that your contributions are dual licensed under MIT OR
Apache-2.0, as described in the README.

## Coding guidelines

Read `CODING-GUIDELINES.md` before you write code. It holds the rules shared by every Nokor IM and
Veasna Messenger repository: where code goes, errors, sync loops, compatibility, style by
language and pull requests. Run its checklist before you open a pull request.
