# AGENTS.md - ncp-products

## Purpose

Legacy zero-dependency ISO C99 turnkey daemons extracted from `nomancry/products`.

## Boundary

- `nc-*` directories here (`nc-authd`, `nc-gateway`, `nc-kv`, `nc-ledgerd`, `nc-mq`, `nc-searchd`, `nc-telemetryd`) are ISO C99 daemons depending on `nomancry/runtime/` headers.
- They are distinct from the 6 pure-NC daemons (`ncp-db`, `ncp-broker`, `ncp-vault`, `ncp-gateway`, `ncp-metrics`, `ncp-storage`).

## Conventions

- Compile with `gcc -std=c99 -O2 -Wall -Wextra -Werror` and `-I . -I <nomancry>/runtime`.
- Required link flags: `nc-gateway` test (`-lpthread`), `nc-ledgerd` test/main (`-lpthread`), `nc-telemetryd` test (`-lm`).
- Keep `test_fullstack_products_e2e.c` includes relative to the repo root (no `products/` prefix).
- Use `nc`, `nomancry-inprod`, and `.nc` naming consistently.
