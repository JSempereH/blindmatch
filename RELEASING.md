# Releasing

Releases are published by [.github/workflows/release.yml](.github/workflows/release.yml) when a
tag `vX.Y.Z` is pushed. It runs the tests, builds the wheels and the sdist, publishes to PyPI and
crates.io with trusted publishing (no stored tokens) and creates a GitHub release.

## One time setup

1. **PyPI.** Under *Your account > Publishing > Add a new pending publisher*, add project
   `blindmatch`, owner `JSempereH`, repository `blindmatch`, workflow `release.yml`,
   environment `pypi`. The first release creates the project.
2. **crates.io.** Trusted publishing only works for a crate that already exists, so publish
   the first version by hand from a clean checkout of the tag: `cargo login`, then
   `cargo publish -p blindmatch`. Then, in the crate settings on crates.io, add a trusted
   publisher: repository `JSempereH/blindmatch`, workflow `release.yml`, environment `crates-io`.
   Until then the `crates-io` job fails, which does not affect PyPI.
3. **GitHub.** Create the environments `pypi` and `crates-io` (*Settings > Environments*).
   Requiring a reviewer there makes every release wait for a manual approval.

## Each release

1. Update the version in the root `Cargo.toml` (`[workspace.package]`, shared by the crate and
   the Python package) and run `cargo build` so `Cargo.lock` follows.
2. Move the entries under a new heading in `CHANGELOG.md`.
3. Commit, then tag and push: `git tag vX.Y.Z && git push origin main vX.Y.Z`.
