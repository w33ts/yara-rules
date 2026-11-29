# w33t's YARA rules

Standard YARA detections for malware families and investigations. The collection currently has no published detections. The build has been tested with classic YARA 4.5.4 via `yara-python`.

**Ingest from Git.** Clone this repository and configure your consumer to load every `.yar` file under `rules/` recursively, once per file. Each source stands alone and can contain related rules and private helpers.

**Scan with a release.** After the first release, download its source bundle and scan a directory with the classic YARA CLI:

```sh
gh release download --repo w33ts/yara-rules --pattern rules.yar
yara -r rules.yar /path/to/scan
```

**Validate and build.** With `uv` installed, run `uv run scripts/validate.py` from the repository root. Release sources produce `dist/rules.yar`. An empty collection runs the fixture regression only.

**Report a false positive.** Include the rule identifier, tag or commit, engine version, file SHA-256 and a description of the legitimate file. [Open an issue](https://github.com/w33ts/yara-rules/issues/new).
