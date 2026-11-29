# /// script
# requires-python = ">=3.11,<3.14"
# dependencies = [
#   "yara-python @ git+https://github.com/VirusTotal/yara-python.git@dd347a9c54cd086e3a4d93a5379a2bdb53ef32f6",
#   "setuptools==84.2.1",
# ]
# [tool.uv]
# no-build-isolation-package = ["yara-python"]
# ///
"""Build the classic YARA source bundle and run the collection's regression checks."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yara


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
DIST = ROOT / "dist"
REQUIRED_METADATA = ("description", "author", "reference", "date")


def compile_file(path):
    try:
        return yara.compile(filepath=str(path), includes=False)
    except yara.Error as error:
        raise ValueError(f"Compilation failed for {path}: {error}") from error


def build_bundle(directory, output):
    sources = sorted(directory.rglob("*.yar"), key=lambda path: path.as_posix())
    if not sources:
        return None

    with output.open("w", encoding="utf-8", newline="\n") as bundle:
        notice = (ROOT / "LICENSE").read_text(encoding="utf-8").rstrip()
        bundle.write(f"/*\n{notice}\n*/\n\n")
        for source in sources:
            rules = list(compile_file(source))
            if not any(not rule.is_private for rule in rules):
                raise ValueError(f"{source} contains no public detection")
            for rule in rules:
                for key in REQUIRED_METADATA:
                    value = rule.meta.get(key)
                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(f"{source}: {rule.identifier} needs {key} metadata")
            bundle.write(source.read_text(encoding="utf-8-sig"))
            bundle.write("\n")

    compiled = compile_file(output)
    print(f"Compilation ({directory.relative_to(ROOT)}): {len(sources)} standalone file(s) and exact bundle passed")
    return compiled


def check_matches(compiled, path, expected, label):
    actual = {match.rule for match in compiled.match(filepath=str(path))}
    if actual != expected:
        raise ValueError(f"{label}: {path.name}: expected {sorted(expected)}, got {sorted(actual)}")
    print(f"{label}: {path.name}: {', '.join(sorted(actual)) or '0 matches'} (passed)")


def main():
    print(f"Classic YARA {yara.YARA_VERSION}")
    DIST.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=DIST) as temporary:
        staging = Path(temporary)
        fixture = build_bundle(FIXTURES / "rules", staging / "fixture.yar")
        if fixture is None:
            raise ValueError("Missing regression rules")
        candidate = staging / "rules.yar"
        collection = build_bundle(ROOT / "rules", candidate)
        if collection is None:
            print("Compilation (rules): skipped, no release sources")

        check_matches(fixture, FIXTURES / "positive.txt",
                      {"Fixture_Envelope_Note", "Fixture_Envelope_Receipt"},
                      "Known-positive matches (synthetic)")
        print("Known-positive matches (malware samples): untested, no samples in repository checks")
        clean = FIXTURES / "clean.txt"
        check_matches(fixture, clean, set(), "Clean-file tests (fixture bundle)")
        target = DIST / "rules.yar"
        if collection is None:
            target.unlink(missing_ok=True)
            print("Clean-file tests (release bundle): skipped, no release sources")
        else:
            check_matches(collection, clean, set(), "Clean-file tests (release bundle)")
            candidate.replace(target)
            print("Built dist/rules.yar")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, yara.Error) as error:
        sys.exit(str(error))
