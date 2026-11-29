# w33t's YARA rules

Standard YARA detections for malware families and investigations. The [Kworkerd rules](rules/kworkerd.yar) cover the downloaded Linux guard, the decoded agent, and the extracted preload library. The build and scan checks run with YARA-X 1.25.0 and classic YARA 4.5.8.

**Ingest from Git.** Clone this repository and configure your consumer to load every `.yar` file under `rules/` recursively, once per file. Each source stands alone and can contain related rules and private helpers.

**Scan with a release.** After the first release, download its source bundle and scan a directory with the YARA-X CLI:

```sh
gh release download --repo w33ts/yara-rules --pattern rules.yar
yr scan --recursive rules.yar /path/to/scan
```

For classic YARA, use `yara -r rules.yar /path/to/scan`.

**Validate and build.** With Git, `uv`, and a C build toolchain installed, run `uv run --locked scripts/validate.py` from the repository root. The first run builds the pinned scanner from source. Release sources produce `dist/rules.yar`. An empty collection runs the fixture regression only.

**Redistribution.** Keep the copyright notice, license conditions, and disclaimer with redistributed rules. The standalone bundle includes the full notice. [BSD-2-Clause license](LICENSE)

**Report a false positive.** Include the rule identifier, tag or commit, engine version, file SHA-256 and a description of the legitimate file. [Open an issue](https://github.com/w33ts/yara-rules/issues/new).
