# Maintaining the collection

Keep one editable, self-contained standard YARA file per malware family or investigation under `rules/`. Extend the existing file when adding a related detection. Put private helpers before the rules that use them. Give every rule, including private helpers, an identifier unique across the collection. Each file must compile independently with YARA-X and classic YARA. Keep includes, aggregate copies, generated bundles and test-only rules outside the source tree.

## Metadata and evidence

- Require nonempty `description`, `author`, `reference` and `date` strings. Describe the exact matching artifact and stage, such as the downloaded installer or the extracted payload.
- Use `author = "w33t"` for w33t's new rules. Retain existing authorship and credits. Cite a source that supports the detection.
- Use ISO dates (`YYYY-MM-DD`) for new work. Preserve published identifiers and creation dates. Set `modified` to the date of a detection change.
- Before recording a SHA-256 as a known positive, scan the same file with the changed rule, verify the intended public identifier matched and compute the digest from those bytes. A hash cited in a report is insufficient evidence on its own.
- Flag missing references, samples or attribution in the review. Leave unsupported claims out of metadata and resolve missing required fields before adding a rule.

## Validation and release

From the repository root, run `uv run --locked scripts/validate.py`. It compiles sources individually and as a single bundle, then checks expected matches and clean files using harmless fixtures. With release sources present, it also scans the clean fixture with the release bundle. Record any additional sample or clean-corpus results separately, including which tests lacked inputs.

Review changed rules with the installed `yara-authoring:yara-rule-authoring` skill. Run compilation and fixture scans with both engines through the validation command.

When updating YARA-X, verify the official package version. For classic YARA, verify the upstream binding commit and its libyara submodule. Regenerate `scripts/validate.py.lock` with `uv lock --script scripts/validate.py`, and record the engine versions printed by validation.

Once there are real detections, a release admin can tag a commit on protected `main` (for example, `v1.0.0`). Version tags are immutable. The release bundle carries the full BSD-2-Clause notice from `LICENSE`.
