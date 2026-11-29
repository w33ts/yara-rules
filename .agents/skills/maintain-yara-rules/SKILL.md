---
name: maintain-yara-rules
description: Add, revise or review detections in this YARA collection and report their validation evidence.
---

Read the repository's `AGENTS.md`. Identify the artifact and investigation, search `rules/` for the family and existing identifiers, and extend its file when one exists. For a new investigation, create one self-contained `.yar` source.

Apply the metadata and evidence conventions in `AGENTS.md`. Compare edits with the published rule to preserve its identity, creation date and attribution. Record which artifact was actually scanned and any missing evidence.

Invoke the installed `yara-authoring:yara-rule-authoring` skill on the changed rule files. Use its review findings within the collection's YARA-X and classic YARA compatibility requirements. If the skill or a review tool is unavailable, identify the skipped review step and continue with the independent repository checks.

Run `uv run --locked scripts/validate.py` from the root. For supplied sample evidence, confirm the intended identifier against the exact artifact before recording its SHA-256. Summarize independent and bundle compilation, expected and observed positive matches, clean-file counts and results, upstream review findings and unresolved evidence. Distinguish synthetic fixture results from real sample validation.
