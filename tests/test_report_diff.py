"""CLAUDE SAYS: Tests for the diff of a single entity, independent of the report version."""

from reccmp.difflib import SequenceMatcher
from reccmp.report.diff import RawDiffOutput, raw_diff_to_udiff, trim_context


def make_rdiff(orig: list[str], recomp: list[str]) -> RawDiffOutput:
    return RawDiffOutput(
        codes=SequenceMatcher(orig, recomp).get_opcodes(),
        orig_addrs=[0x1000 + i for i in range(len(orig))],
        orig_text=orig,
        recomp_addrs=[0x2000 + i for i in range(len(recomp))],
        recomp_text=recomp,
    )


def long_rdiff() -> RawDiffOutput:
    """CLAUDE SAYS: 60 instructions with changes near the start and at the end.
    There is a long run of equal instructions in between."""
    orig = [f"inst {i}" for i in range(60)]
    recomp = list(orig)
    recomp[3] = "changed 3"
    recomp[57] = "changed 57"
    return make_rdiff(orig, recomp)


def test_new_diff_is_complete():
    """CLAUDE SAYS: A diff created from the instruction lists has the text of every instruction."""
    rdiff = long_rdiff()
    assert rdiff.is_complete
    assert rdiff.context is None
    assert rdiff.orig_addrs == list(range(0x1000, 0x1000 + 60))
    assert rdiff.orig_text[3] == "inst 3"
    assert rdiff.recomp_text[3] == "changed 3"


def test_trim_context_keeps_every_address():
    """CLAUDE SAYS: Text is left out but the addresses and opcodes are always complete."""
    rdiff = long_rdiff()
    trimmed = trim_context(rdiff, 2)
    assert not trimmed.is_complete
    assert trimmed.context == 2
    assert trimmed.codes == rdiff.codes
    assert trimmed.orig_addrs == rdiff.orig_addrs
    assert trimmed.recomp_addrs == rdiff.recomp_addrs
    assert len(trimmed.orig_text) == len(trimmed.orig_addrs)
    assert len(trimmed.recomp_text) == len(trimmed.recomp_addrs)

    # CLAUDE SAYS: Text kept: two instructions on either side of each change.
    kept = [i for i, text in enumerate(trimmed.orig_text) if text]
    assert kept == [1, 2, 3, 4, 5, 55, 56, 57, 58, 59]
    assert trimmed.orig_text[3] == "inst 3"
    assert trimmed.recomp_text[3] == "changed 3"


def test_trim_context_returns_copy():
    """CLAUDE SAYS: Trimming does not change the complete diff."""
    rdiff = long_rdiff()
    trim_context(rdiff, 2)
    assert rdiff.is_complete
    assert all(rdiff.orig_text)


def test_trim_context_cannot_add_text():
    """CLAUDE SAYS: Trimming an already trimmed diff to more lines keeps the fewer lines."""
    trimmed = trim_context(long_rdiff(), 2)
    assert trim_context(trimmed, 10) is trimmed
    assert trim_context(trimmed, 1).context == 1


def test_trim_context_no_changes():
    """CLAUDE SAYS: If there are no changes, no text is required for a grouped diff."""
    trimmed = trim_context(make_rdiff(["a", "b"], ["a", "b"]), 10)
    assert trimmed.orig_text == ["", ""]
    assert trimmed.recomp_text == ["", ""]


def test_udiff_from_trimmed_diff():
    """CLAUDE SAYS: The trimmed diff has enough text to create the grouped diff."""
    rdiff = long_rdiff()
    assert raw_diff_to_udiff(trim_context(rdiff, 10)) == raw_diff_to_udiff(rdiff)


def test_udiff_ungrouped():
    """CLAUDE SAYS: The ungrouped diff of a complete diff shows every instruction."""
    udiff = raw_diff_to_udiff(long_rdiff(), grouped=False)
    assert len(udiff) == 1
    assert udiff[0][0] == "@@ -0x1000,60 +0x2000,60 @@"
