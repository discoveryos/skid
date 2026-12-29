# skid demo

This directory holds a walkthrough for the self-contained demo that
`skid demo` generates. Nothing here needs to be checked in — the command
creates a registry, packs archives, compiles the index and writes a project
that depends on `alpha`.

## One-shot run

```console
$ ./demo/run.sh            # uses target/release/skid if present
```

The script:

1. builds `skid` if needed,
2. runs `skid demo <scratch>` → `registry/`, `index.skididx`, `project/`,
3. installs offline into `env/`,
4. prints the tree, runs the materialized binary, and shows `skid doctor`.

## What gets generated

```text
demo-out/
  src/alpha/…          package sources (pkg.toml, bin/alpha, share/)
  src/beta/…
  src/gamma/…
  registry/
    alpha.json         {"name": "alpha", "versions": [{ "vers", "cksum", "url", "deps" }]}
    beta.json
    gamma.json
    alpha-1.0.0.skdp   packed archives (sha256 recorded in the metadata)
    beta-1.2.0.skdp
    gamma-0.4.1.skdp
  index.skididx        binary index (SKIDIDX1)
  project/pkg.toml     [dependencies] alpha = "^1.0"
  cache/               the CAS used by this demo
  env/                 the materialized environment
```

Dependency graph: `alpha 1.0.0 → beta 1.2.0 → gamma 0.4.1`.

## Try things

```console
$ cd demo-out/project
$ skid tree   --index ../index.skididx --store ../cache
$ skid why gamma --index ../index.skididx --store ../cache
$ skid list   --env ../env --json
$ skid gc     --store ../cache --dry-run
$ skid remove alpha --index ../index.skididx --store ../cache --env ../env
```
