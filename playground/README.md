# Try @solidora/cryptography

- `native.ts`: the production provider. The keys and nonces change on every run.
- `deterministic.ts`: the test providers. The keys and nonces are the same on every run.
- `message.ts`: the application code both of them use.
- `hex.ts`: prints bytes in a readable form.

Edit a file, then run it again in the terminal:

```bash
npm run native
npm run deterministic
```
