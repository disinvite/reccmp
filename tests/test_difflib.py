import difflib
import random
import string

from reccmp.difflib import SequenceMatcher, get_grouped_opcodes


def test_verify_native_sequencematcher():
    rng = random.Random(0)

    for _ in range(500):
        a = rng.choices(string.ascii_lowercase, k=rng.randint(0, 300))
        b = rng.choices(string.ascii_lowercase, k=rng.randint(0, 300))

        expected = difflib.SequenceMatcher(None, a, b, autojunk=False)
        actual = SequenceMatcher(a, b)

        assert actual.get_opcodes() == expected.get_opcodes(), f"{a=} {b=}"
        assert actual.ratio() == expected.ratio(), f"{a=} {b=}"


def test_grouped_opcodes_does_not_modify_input():
    """CLAUDE SAYS: get_grouped_opcodes trims the leading and trailing equal runs.
    It should not do this to the caller's list."""
    orig = [f"inst {i}" for i in range(20)]
    recomp = list(orig)
    recomp[10] = "changed 10"
    codes = SequenceMatcher(orig, recomp).get_opcodes()
    before = list(codes)
    list(get_grouped_opcodes(codes, n=2))
    assert codes == before
