# Contributing to httpx.zig

Thank you for your interest in contributing to httpx.zig.

## Before You Start

- Read the project documentation: https://muhammad-fiaz.github.io/httpx.zig/
- Review the code of conduct in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Search existing issues and pull requests before opening a new one

## Development Setup

1. Install Zig 0.17.0 or newer (`0.17.1` is tested in CI).
2. Clone the repository.
3. From the repository root, run:

```bash
zig build
zig build test --summary all
```

## Build, Format, and Test Commands

- Check formatting:

```bash
zig fmt --check src/ examples/
```

- Build project:

```bash
zig build
```

- Run unit and integration tests:

```bash
zig build test --summary all
```

- Cross-compile for a specific target:

```bash
zig build -Dtarget=aarch64-linux
```

- Build all runnable examples:

```bash
zig build build-all-examples -j2 --summary all
```

- Run benchmarks:

```bash
zig build bench
```

- Generate native Zig autodocs (`zig-out/docs/`):

```bash
zig build docs
```

## Contribution Workflow

1. Fork the repository.
2. Create a feature branch from `main`.
3. Make focused changes with clear commit messages.
4. Add or update tests for behavior changes.
5. Update docs when public behavior changes.
6. Run formatting, build, and test commands locally.
7. Open a pull request with a clear summary.

## Pull Request Guidelines

- Keep changes scoped to one concern where possible.
- Do not include unrelated refactors.
- Preserve existing public APIs unless the change requires it.
- For breaking changes, include migration notes in the PR description.

## Documentation Updates

If your change affects behavior, update the relevant files under `docs/content/docs/` so guides, API tables, Mermaid diagrams, and runnable examples stay synchronized with `src/`.

The documentation site in `docs/` uses Astro, Fumadocs, React islands, shadcn UI, Tailwind CSS, and Bun:

```bash
cd docs
bun install --frozen-lockfile
bun run types:check
bun run build
```

For local interactive development, run `bun run dev` from `docs/` and open `http://127.0.0.1:4321/httpx.zig/`.

## Versioning

Package version metadata is maintained in `build.zig.zon`. See [GitHub Releases](https://github.com/muhammad-fiaz/httpx.zig/releases) for release history and changelogs.
