private rule Fixture_Envelope
{
    meta:
        description = "Detects the opening marker of the synthetic text envelope"
        author = "w33t"
        reference = "tests/fixtures/positive.txt"
        date = "2026-11-29"
    strings:
        $marker = "YARA collection regression envelope"
    condition:
        $marker at 0
}

rule Fixture_Envelope_Note
{
    meta:
        description = "Detects a synthetic text envelope containing the note marker"
        author = "w33t"
        reference = "tests/fixtures/positive.txt"
        date = "2026-11-29"
    strings:
        $note = "Enclosed note for the collection test."
    condition:
        Fixture_Envelope and $note
}

rule Fixture_Envelope_Receipt
{
    meta:
        description = "Detects a synthetic text envelope containing the receipt marker"
        author = "w33t"
        reference = "tests/fixtures/positive.txt"
        date = "2026-11-29"
    strings:
        $receipt = "Enclosed receipt for the collection test."
    condition:
        Fixture_Envelope and $receipt
}
