"""CLAUDE SAYS: Version 2 report format.

Every entity's diff uses the same layout, whether it includes the text of every
instruction or leaves out runs of equal instructions:
- `codes`: the diff opcodes `[tag, i1, i2, j1, j2]` for the whole entity.
- `orig_deltas`, `recomp_deltas`: one entry per instruction on each side.
  Each is the distance from this instruction to the next one: the size of the instruction,
  plus any gap in the listing.
  The first instruction is at the entity's `address` (or `recomp` address), so the address
  of instruction `i` is the entity address plus the sum of the deltas before it.
  The last delta is an estimate: the distance to the end of the entity, using its `size`
  (or `recomp_size`). It is 0 if the size is unknown or the row is past the end.
  For vtables, each row is a vtable slot (4 bytes).
- `orig_text`, `recomp_text`: same length as the offset lists. Empty string where the text was left out.
- `context`: how many equal instructions around each change have their text.
  Omitted if all text is present.

Report-wide fields:
- `aggregate`: true if the report was created by `reccmp-aggregate`. The `recomp`
  address of every entity is 0.

This replaces the version 1 "unified diff" structure, where the diff was already
split into groups for display and the instructions between groups were lost.
"""

from datetime import datetime
from dataclasses import dataclass, field
from itertools import accumulate, pairwise
from typing import Literal
from pydantic import BaseModel
from reccmp.difflib import DiffOpcode
from reccmp.types import EntityType
from .diff import RawDiffOutput, trim_context
from .internal import ReccmpReportEntity, ReccmpStatusReport


def get_diff_for_entity(entity: ReccmpReportEntity) -> RawDiffOutput | None:
    """CLAUDE SAYS: Create the diff for this entity to add to a version 2 report.

    Follows the same rules as the version 1 report for when to include a diff:
    - Vtables always have the complete diff (all text), even if they match.
    - Functions have a diff if they are an effective match or not 100% accurate.
      Only the text within 10 instructions of each change is kept.
    - No diff for anything else, or if the entity has no diff data.

    A version 1 unified diff cannot be converted because it does not
    have the addresses of instructions outside its groups."""
    if entity.rdiff is None:
        return None

    if entity.type == EntityType.VTABLE:
        return entity.rdiff

    if entity.is_effective_match or entity.accuracy != 1.0:
        # CLAUDE SAYS: Must be at least the number of lines shown by `raw_diff_to_udiff`.
        return trim_context(entity.rdiff, 10)

    return None


def _to_deltas(addrs: list[int], base: int, size: int | None) -> list[int]:
    if not addrs:
        return []

    # CLAUDE SAYS: The base address is not stored, so the first instruction must be there.
    assert addrs[0] == base

    # CLAUDE SAYS: If one vtable is shorter, its last rows are past the end.
    last = max(0, base + (size or 0) - addrs[-1])
    return [after - addr for addr, after in pairwise(addrs)] + [last]


def _from_deltas(deltas: list[int], base: int) -> list[int]:
    return list(accumulate(deltas, initial=base))[:-1]


@dataclass
class JSONDiffVersion2:
    codes: list[DiffOpcode] = field(default_factory=list)
    orig_deltas: list[int] = field(default_factory=list)
    recomp_deltas: list[int] = field(default_factory=list)
    orig_text: list[str] = field(default_factory=list)
    recomp_text: list[str] = field(default_factory=list)
    context: int | None = None

    @classmethod
    def from_diff(
        cls, diff: RawDiffOutput, entity: ReccmpReportEntity
    ) -> "JSONDiffVersion2":
        return cls(
            codes=diff.codes,
            orig_deltas=_to_deltas(diff.orig_addrs, entity.orig_addr, entity.orig_size),
            recomp_deltas=_to_deltas(
                diff.recomp_addrs, entity.recomp_addr or 0, entity.recomp_size
            ),
            orig_text=diff.orig_text,
            recomp_text=diff.recomp_text,
            context=diff.context,
        )

    def to_diff(self, orig_base: int, recomp_base: int) -> RawDiffOutput:
        return RawDiffOutput(
            codes=self.codes,
            orig_addrs=_from_deltas(self.orig_deltas, orig_base),
            recomp_addrs=_from_deltas(self.recomp_deltas, recomp_base),
            orig_text=self.orig_text,
            recomp_text=self.recomp_text,
            context=self.context,
        )


@dataclass
class JSONEntityVersion2:
    # pylint:disable=too-many-instance-attributes
    address: int
    name: str
    matching: float
    type: EntityType
    # Optional fields
    recomp: int | None = None
    size: int | None = None
    recomp_size: int | None = None
    stub: bool = False
    library: bool = False
    effective: bool = False
    diff: JSONDiffVersion2 | None = None


class JSONReportVersion2(BaseModel):
    file: str
    format: Literal[2]
    timestamp: float
    data: list[JSONEntityVersion2]
    function_count: int | None = None
    aggregate: bool = False


def _serialize_version_2(
    report: ReccmpStatusReport,
    diff_included: bool = False,
) -> JSONReportVersion2:
    entities = []

    for addr, e in report.entities.items():
        if not e.is_matched():
            continue

        # The dict key and the entity's `orig_addr` property should never differ.
        assert addr == e.orig_addr

        diff = get_diff_for_entity(e) if diff_included else None

        report_ent = JSONEntityVersion2(
            address=addr,
            name=e.name,
            matching=e.accuracy,
            type=e.type,
            recomp=e.recomp_addr,
            size=e.orig_size,
            recomp_size=e.recomp_size,
            stub=e.is_stub,
            library=e.is_library,
            effective=e.is_effective_match,
            diff=(JSONDiffVersion2.from_diff(diff, e) if diff is not None else None),
        )

        entities.append(report_ent)

    # Recalculate before freezing the value.
    report.update_function_count()

    return JSONReportVersion2(
        file=report.filename,
        format=2,
        timestamp=report.timestamp.timestamp(),
        data=entities,
        function_count=report.function_count,
        aggregate=report.is_aggregate,
    )


def _deserialize_version_2(obj: JSONReportVersion2) -> ReccmpStatusReport:
    report = ReccmpStatusReport(
        filename=obj.file,
        timestamp=datetime.fromtimestamp(obj.timestamp),
        from_version=2,
    )
    report.function_count = obj.function_count or 0
    report.is_aggregate = obj.aggregate

    for e in obj.data:
        report.entities[e.address] = ReccmpReportEntity(
            orig_addr=e.address,
            name=e.name,
            accuracy=e.matching,
            type=e.type,
            recomp_addr=e.recomp,
            orig_size=e.size,
            recomp_size=e.recomp_size,
            is_stub=e.stub,
            is_library=e.library,
            is_effective_match=e.effective,
            rdiff=(
                e.diff.to_diff(e.address, e.recomp or 0) if e.diff is not None else None
            ),
        )

    report.update_function_count()
    return report
