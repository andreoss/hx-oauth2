# AGENTS.md

OAuth 2.0 server and client in Haskell. Library first, service second.

## Check
```sh
cabal build all && cabal test all
./bin/coverage             # gate 85%
./bin/cross-test           # needs Go
./bin/cross-test-client    # needs Go
hlint modules example
fourmolu --mode check $(find modules example -name '*.hs')
```

## Design
- One package per module; each is usable without those it does not depend on.
- `core` is pure: no framework, no HTTP server.
- Ports and adapters; time and entropy are classes.
- Parse, don't validate; typed ids; one error type.
- Start minimal; add nothing before it is needed.
- The RFC wins over convenience; RFC 9700 is the baseline.

## Code
- Idiomatic Haskell: lawful classes, newtypes, total functions.
- No comments; one-line Haddock up to 80 characters is allowed.
- Builds on GHC 9.8 and 9.10; warnings are errors.

## Tests
- Test first; cover refusals as well as successes.
- Harnesses and demos live in `example/` only.

## Security
- No cryptographic primitives here; use the audited library.
- No token, code or secret in logs, metrics or errors.
- Secrets and tokens are hashed at rest and compared in constant time.
- Codes and refresh tokens are single-use, consumed atomically.

## Commits
- One step each, at most 80 characters, no roles or ticket ids.
- Keep code, docs and messages neutral: no brands, nothing about the local
  environment.
- Ask before big actions.
