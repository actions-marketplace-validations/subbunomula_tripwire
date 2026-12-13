# Contributing to Tripwire

## Local Setup

```bash
git clone [https://github.com/subbunomula/tripwire.git](https://github.com/subbunomula/tripwire.git)
cd tripwire && npm ci && npm run build && npm test
```

## Adding Rules or Frameworks

1. Add AST detection in `packages/core` with true-positive and true-negative unit tests.
2. Run `npm run build && npm test`.
3. Open a PR with before/after examples.
