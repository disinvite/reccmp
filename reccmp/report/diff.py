import dataclasses
from typing import Iterable, Sequence
from typing_extensions import NotRequired, TypedDict
from reccmp.difflib import DiffOpcode, get_grouped_opcodes


@dataclasses.dataclass
class RawDiffOutput:
    """CLAUDE SAYS: The diff of an entity's instructions in the orig and recomp images.

    The opcodes and the address of every instruction on both sides are always present,
    so the full structure (the "skeleton") of the entity is known. Each `*_text` list
    has the same length as the matching `*_addrs` list.

    For vtables, the address of each row is the address of the vtable slot.

    The diff starts complete, with the text of every instruction (`context` is None).
    `trim_context` creates an incomplete copy: the text is an empty string for each instruction
    that would not appear in a unified diff with `context` lines of context.
    The left-out text cannot be restored.
    - `context` None: every instruction has its text.
    - `context` n: text is present for each non-equal instruction and for up to `n`
      equal instructions before and after each change. Any unified diff with `n`
      or fewer context lines can be created from this object.
    """

    codes: list[DiffOpcode] = dataclasses.field(default_factory=list)
    orig_addrs: list[int] = dataclasses.field(default_factory=list)
    recomp_addrs: list[int] = dataclasses.field(default_factory=list)
    orig_text: list[str] = dataclasses.field(default_factory=list)
    recomp_text: list[str] = dataclasses.field(default_factory=list)
    context: int | None = None

    @property
    def is_complete(self) -> bool:
        """CLAUDE SAYS: True if the text for every instruction is included."""
        return self.context is None


def trim_context(diff: RawDiffOutput, context: int) -> RawDiffOutput:
    """CLAUDE SAYS: Return a copy of the diff with only the text that would appear in a unified diff
    with `context` equal instructions around each change. The addresses and opcodes are kept.
    This cannot be undone. If the diff is already trimmed to fewer lines, it is returned as-is.
    """
    if diff.context is not None and diff.context <= context:
        return diff

    orig_text = [""] * len(diff.orig_text)
    recomp_text = [""] * len(diff.recomp_text)

    for group in get_grouped_opcodes(diff.codes, n=context):
        for _, i1, i2, j1, j2 in group:
            orig_text[i1:i2] = diff.orig_text[i1:i2]
            recomp_text[j1:j2] = diff.recomp_text[j1:j2]

    return dataclasses.replace(
        diff,
        codes=list(diff.codes),
        orig_addrs=list(diff.orig_addrs),
        recomp_addrs=list(diff.recomp_addrs),
        orig_text=orig_text,
        recomp_text=recomp_text,
        context=context,
    )


@dataclasses.dataclass
class EntityCompareResult:
    diff: RawDiffOutput = dataclasses.field(default_factory=RawDiffOutput)
    is_effective_match: bool = False
    match_ratio: float = 0.0
    orig_size: int | None = None
    recomp_size: int | None = None
    """CLAUDE SAYS: Number of bytes compared in each image. Does not include vtable alignment padding."""


class MatchingOrMismatchingBlock(TypedDict):
    # I tried a union and narrowing, but this does not work in mypy - see https://github.com/python/mypy/issues/11080
    both: NotRequired[list[tuple[str, str, str]]]
    orig: NotRequired[list[tuple[str, str]]]
    recomp: NotRequired[list[tuple[str, str]]]


# tuple[str, list[...]]: One contiguous part of the diff (without skipping matching code)
# list[...]: The list of all the contiguous diffs of a given function
CombinedDiffOutput = list[tuple[str, list[MatchingOrMismatchingBlock]]]


def combined_diff(
    grouped_opcodes: Iterable[Sequence[DiffOpcode]],
    diff: RawDiffOutput,
) -> CombinedDiffOutput:
    """Generate unified diff output using the addrs and instruction text from `diff` and the
    opcode groups created by `get_grouped_opcodes`.

    Diff hunks are the lines wrapped with "@@" that indicate the start of a group. The format we use is:

    @@ -(first orig addr),(count of orig instructions) +(first recomp addr),(count of recomp instructions) @@
    """
    unified_diff = []

    def fmt(addr: int) -> str:
        return f"{addr:#x}"

    for group in grouped_opcodes:
        subgroups: list[MatchingOrMismatchingBlock] = []

        first, last = group[0], group[-1]
        orig_addrs = diff.orig_addrs[first[1] : last[2]]
        recomp_addrs = diff.recomp_addrs[first[3] : last[4]]

        for code, i1, i2, j1, j2 in group:
            if code == "equal":
                # The sections are equal, so the list slices are guaranteed
                # to have the same length. We only need the diffed value (asm text)
                # from one of the lists, but we need the addresses from both.
                both = [
                    # Prefer recomp over orig instruction because it may have more information (e.g. source code line)
                    (fmt(orig_addr), recomp_line, fmt(recomp_addr))
                    for orig_addr, recomp_addr, recomp_line in zip(
                        diff.orig_addrs[i1:i2],
                        diff.recomp_addrs[j1:j2],
                        diff.recomp_text[j1:j2],
                    )
                ]

                subgroups.append({"both": both})
            else:
                subgroups.append(
                    {
                        "orig": [
                            (fmt(addr), line)
                            for addr, line in zip(
                                diff.orig_addrs[i1:i2], diff.orig_text[i1:i2]
                            )
                        ],
                        "recomp": [
                            (fmt(addr), line)
                            for addr, line in zip(
                                diff.recomp_addrs[j1:j2], diff.recomp_text[j1:j2]
                            )
                        ],
                    }
                )

        orig_first = fmt(min(orig_addrs)) if orig_addrs else "0"
        recomp_first = fmt(min(recomp_addrs)) if recomp_addrs else "0"

        diff_slug = (
            f"@@ -{orig_first},{len(orig_addrs)} +{recomp_first},{len(recomp_addrs)} @@"
        )

        unified_diff.append((diff_slug, subgroups))

    return unified_diff


def raw_diff_to_udiff(
    diff: RawDiffOutput, *, grouped: bool = True
) -> CombinedDiffOutput:
    if grouped:
        opcode_groups = list(get_grouped_opcodes(diff.codes, n=10))
    else:
        # One group.
        opcode_groups = [diff.codes]

    return combined_diff(opcode_groups, diff)
