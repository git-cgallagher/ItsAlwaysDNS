# Contributing

## Report a bug or suggest a feature
Use the [issue forms](https://github.com/git-cgallagher/ItsAlwaysDNS/issues/new/choose). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

`itsalwaysdns status`, `log` and `doctor` print real domains, DNS servers and network details. Replace them with placeholders such as `lab.example` and `10.0.10.53` before you post any output.

## Make a change
1. Branch from `main`. Changes reach `main` only through a pull request.
2. Make the change, with a test when behavior changes. [docs/development.md](docs/development.md) covers the code layout, how to run a daemon without administrator rights, and how to build on each platform.
3. Run the tests:
   ```bash
   cargo test
   ```
4. If you touched `src/platform/`, type-check the other platforms with the commands in [docs/development.md](docs/development.md#cross-checking-other-platforms).
5. Update the docs that describe what you changed, and add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
6. Open a pull request and fill in the template.

## Rules for this codebase
- **Clean room.** ItsAlwaysDNS reimplements YogaDNS's features from public documentation and observed behavior. Never contribute code, text or assets taken from YogaDNS or another DNS client, and don't disassemble its binaries. [docs/clean-room/](docs/clean-room/) records the sources.
- **No private details.** Keep secrets and real zones, DNS servers and company names out of code, tests, docs and commits. Your own settings belong in `config.local.toml`, which git ignores.
- **DNS must recover.** A change to interception has to leave the system's DNS working if the service crashes, stops or is uninstalled.

Contributions are accepted under the [MIT license](LICENSE). By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md).
