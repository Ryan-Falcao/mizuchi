<p align="center">
  <img src="assets/mizuchi-banner.jpg" alt="Mizuchi — Japanese water-dragon sumi-e banner" width="100%" />
</p>

<h1 align="center">Mizuchi (<code>mizu</code>)</h1>

<p align="center">
  <strong>Deterministic Semantic Impact &amp; Blast Radius Analyzer for Pull Requests — written in safe Rust + <code>tree-sitter</code>.</strong>
</p>

> `git diff` compares lines of text (1970s). **Mizuchi** (`mizu`) sweeps across your entire code tree like a wave — comparing **behavior, contracts, security boundaries, and blast radius** in milliseconds, 100% offline, with zero LLM calls.

---

## Why Mizuchi (`mizu`)?

AI coding agents generate Pull Requests up to 3x faster than human engineers can review them. Reviewers burn time reading formatting noise and miss subtle regressions:
- An HTTP route silently losing `@login_required`, `Depends(get_current_user)`, `requireAuth`, `@UseGuards(...)`, or `getServerSession()`
- A public function, method, or TypeScript `interface` changing its contract with 10+ downstream callers
- A previously pure helper introducing `subprocess`/`child_process`, SQL, or network side effects
- High-impact modules modified with zero test coverage updates

`mizu` runs deterministically over your Git diff using **native `tree-sitter` AST parsing** and a **reverse dependency graph (BFS)** to tell you in milliseconds *what actually matters* and *in what order to review it*.

---

## Features (v0.5 — Python + TypeScript/JS + Rust + Go + Rayon + SARIF 2.1)

- **Polyglot Multi-Language Engine:** Automatically analyzes **Python** (`.py`), **TypeScript / JavaScript** (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`), **Rust** (`.rs`), and **Go** (`.go`) in the same repository via a pluggable `LangRegistry` (or scope with `--lang python|ts|rust|go`).
- **Multi-Core Parallelism (`rayon`):** Repository file indexing, AST parsing, reverse dependency graph construction, and diff parsing all execute in parallel across CPU cores with 100% deterministic output ordering.
- **Zero-Noise Cosmetic Filtering:** Computes normalized semantic AST hashes (ignoring comments, blank lines, Prettier/Ruff/Black/`rustfmt`/`gofmt` formatting, semicolons, trailing commas, and quote style churn) so reviewers can skip cosmetic files safely.
- **Dependency Graph & Blast Radius:** Indexes repository imports/re-exports (Python relative imports, TS/JS relative imports, `.js` ESM specifiers, `index.ts` barrel re-exports, `@/` path aliases, Rust `use crate::`/`super::`/`self::`/`mod`, and Go module package imports) and computes transitive blast radius via BFS.
- **Deterministic Risk Detectors:**
  - `AUTH-DROP` (**CRITICAL**): Detects removed auth guards across FastAPI/Flask (`@login_required`, `Depends(...)`), Express/Fastify (`router.use(auth)`, middleware args, `preHandler` hooks), NestJS (`@UseGuards(...)`, `@Public()` override), Next.js App Router / Pages API (`getServerSession()`, `withAuth(...)`), Rust Axum/Actix/Rocket (`.layer(...)`, `#[protect]`, `AuthUser`/`Claims` extractors), and Go `net/http`/Gin/Echo/Fiber (`r.Use(...)`, `r.Group(...)`, middleware args, wrapper HOFs).
  - `PUBLIC-ROUTE` (**HIGH**): Flags newly introduced mutating/sensitive HTTP routes without auth guards.
  - `CONTRACT-BREAK` (**CRITICAL / HIGH**): Detects removed public functions/classes/methods, parameter signature changes, return type shifts, TS `export interface`/`type`, Rust `pub struct`/`enum`/`trait`/`type`, and Go exported `func`/`method`/`struct`/`interface` edits, plus sync ↔ async flips — escalated to `CRITICAL` when downstream callers exist.
  - `NEW-SIDE-EFFECT` (**HIGH / MEDIUM**): Flags functions introducing new `SHELL/EXEC` (`subprocess`, `child_process`, `Command::new`, `exec.Command`, `eval`), `DATABASE` (`cursor.execute`, `prisma.*`, `sqlx::*`, `db.Exec`/`db.Query`), `NETWORK` (`requests`, `fetch`, `axios`, `reqwest::*`, `http.Get`/`Post`), `FILESYSTEM` (`open`, `fs.*`, `std::fs::*`, `os.WriteFile`), or `ENV` (`os.environ`, `process.env`, `std::env::var`, `os.Getenv`) side effects.
  - `UNCOVERED-DIFF` (**MEDIUM**): Flags high-impact modified modules when no test files were updated in the diff.
  - `DEPS-DRIFT` (**CRITICAL / HIGH / MEDIUM**): Detects dependency manifest drift across `package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, and `go.mod` — flagging added/removed/major-bumped packages, unpinned/URL specs (`*`, `latest`, `git+`), custom Python index URLs (`--extra-index-url`), and suspicious npm lifecycle scripts (`preinstall`/`postinstall`).
- **Multiple Renderers:** ANSI CLI output, GitHub PR Markdown (including auto-generated **Mermaid Blast Radius graph**), machine-readable JSON, and **SARIF 2.1.0** for GitHub Code Scanning.
- **Safe Systems-First Rust Architecture:** `#![forbid(unsafe_code)]`, trait-based `LangAdapter` polymorphism, `LangRegistry`, zero shell-quoting bugs (`std::process::Command`), and `cargo clippy` clean across Linux, macOS, and Windows.

---

## Build from Source

Requires Rust (`rustc` & `cargo`, edition 2021) and `git`.

```bash
cargo build --release
cargo test
```

This builds both `target/release/mizu` (short primary CLI) and `target/release/mizuchi` (full-name alias).

---

## Usage

```bash
# Analyze last commit
mizu diff HEAD~1..HEAD

# Analyze branch against main
mizu diff main..HEAD

# Analyze uncommitted local changes against HEAD
mizu diff --base HEAD --head WORKTREE

# Scope to a single language (auto | python | ts | rust | go)
mizu diff main..HEAD --lang go

# Generate GitHub PR Markdown report with Mermaid Blast Radius graph
mizu diff main..HEAD --format markdown

# Output structured JSON for CI or AI coding agents
mizu diff main..HEAD --format json

# Output SARIF 2.1.0 for GitHub Code Scanning
mizu diff main..HEAD --format sarif > mizu.sarif

# Enforce CI quality gate (exits with code 2 on CRITICAL findings)
mizu diff main..HEAD --fail-on critical
```

---

## Architecture

```text
assets/
├── mizuchi-banner.jpg     # Sumi-e parchment banner for README
└── mizuchi-icon.jpg       # Square water-dragon emblem / avatar
src/
├── lib.rs                 # Crate root (#![forbid(unsafe_code)])
├── cli.rs                 # Shared CLI argument parser & CI exit-code gates
├── bin/
│   ├── mizu.rs            # Short primary CLI entrypoint (`mizu`)
│   └── mizuchi.rs         # Full-name CLI alias (`mizuchi`)
├── core/
│   └── mod.rs             # FNV-1a 64-bit hashing & ASCII case-insensitive helpers
├── git/
│   └── mod.rs             # Git diff, blob reader, and repo file indexer
├── ast/
│   ├── mod.rs             # `LangAdapter` trait, `SideEffects` bitmask & AST data models
│   ├── registry.rs        # Multi-language adapter registry & dispatch
│   ├── python.rs          # Native tree-sitter Python AST & route/symbol extractor
│   ├── ts.rs              # Native tree-sitter TS/TSX/JS AST (Express/Fastify/NestJS/Next.js)
│   ├── rust_lang.rs       # Native tree-sitter Rust AST (Axum/Actix/Rocket & crate graph)
│   └── go_lang.rs         # Native tree-sitter Go AST (net/http/Gin/Echo/Fiber & pkg graph)
├── analysis/
│   ├── mod.rs             # Rayon-parallel indexing, BFS Blast Radius & detectors
│   └── deps.rs            # Dependency manifest drift detector (package.json, pyproject, requirements, Cargo.toml, go.mod)
└── report/
    └── mod.rs             # CLI, Markdown (+Mermaid), JSON, and SARIF 2.1.0 renderers
```

---

## Roadmap

- [x] **v0.1:** Core engine, Python AST analyzer, Blast Radius BFS, 5 deterministic detectors, CLI/Markdown/JSON renderers, CI + GitHub Action.
- [x] **v0.2:** TypeScript / JavaScript adapter (`tree-sitter-typescript` + `tsx` for Express/Fastify/NestJS/Next.js), multi-language `LangRegistry`, Mizuchi (`mizu`) identity, and full migration to safe Rust (`#![forbid(unsafe_code)]`).
- [x] **v0.3:** SARIF 2.1.0 output (`--format sarif`) for GitHub Code Scanning & dependency manifest (`package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`) drift detector (`DEPS-DRIFT`).
- [x] **v0.4:** Multi-threaded parallel file parsing (`rayon`) + native Rust language adapter (`tree-sitter-rust`, Axum/Actix/Rocket, dogfooding).
- [x] **v0.5:** Native Go (`.go`) language adapter (`net/http`, Gin, Echo, Fiber, `go.mod` drift), end-to-end CLI binary test suite, and automated cross-platform GitHub Release workflow.
