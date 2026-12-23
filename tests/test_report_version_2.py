"""Tests for serializing and deserializing a version 2 report.
The main new feature is a single storage format for entity diffs.
We now support any number of context lines in a unified diff."""

import json
from datetime import datetime
import pytest
from reccmp.difflib import SequenceMatcher
from reccmp.report import (
    ReccmpReportEntity,
    ReccmpStatusReport,
    combine_reports,
    deserialize_reccmp_report,
    serialize_reccmp_report,
)
from reccmp.report.diff import RawDiffOutput, trim_context
from reccmp.types import EntityType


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


def create_report(*entities: ReccmpReportEntity) -> ReccmpStatusReport:
    report = ReccmpStatusReport(filename="test.exe")
    for e in entities:
        report.add_match(e)
    return report


def function(accuracy: float = 0.5, **kwargs) -> ReccmpReportEntity:
    return ReccmpReportEntity(
        orig_addr=0x1000,
        name="test",
        accuracy=accuracy,
        type=EntityType.FUNCTION,
        recomp_addr=0x2000,
        **kwargs,
    )


def round_trip(report: ReccmpStatusReport, **kwargs) -> ReccmpStatusReport:
    return deserialize_reccmp_report(serialize_reccmp_report(report, **kwargs))


def test_round_trip_entity_fields():
    report = create_report(
        ReccmpReportEntity(
            orig_addr=0x1000,
            name="test",
            accuracy=0.25,
            type=EntityType.VTORDISP,
            recomp_addr=0x2000,
            orig_size=0x30,
            recomp_size=0x40,
            is_stub=True,
            is_library=True,
            is_effective_match=True,
        )
    )
    report.function_count = 10
    report.is_aggregate = True
    new = round_trip(report)
    assert new.from_version == 2
    assert new.filename == "test.exe"
    assert new.function_count == 10
    assert new.timestamp == report.timestamp
    assert new.is_aggregate

    e = new.entities[0x1000]
    assert e.name == "test"
    assert e.accuracy == 0.25
    assert e.type == EntityType.VTORDISP
    assert e.recomp_addr == 0x2000
    assert e.orig_size == 0x30
    assert e.recomp_size == 0x40
    assert e.is_stub and e.is_library and e.is_effective_match


def test_diff_excluded():
    report = create_report(function(rdiff=long_rdiff()))
    assert round_trip(report).entities[0x1000].rdiff is None


def test_function_diff_context():
    """CLAUDE SAYS: Function diffs keep the text within 10 instructions of each change."""
    rdiff = long_rdiff()
    report = create_report(function(rdiff=rdiff))
    new = round_trip(report, diff_included=True)
    assert new.entities[0x1000].rdiff == trim_context(rdiff, 10)


def test_no_diff_for_perfect_match():
    rdiff = make_rdiff(["a"], ["a"])
    report = create_report(function(accuracy=1.0, rdiff=rdiff))
    assert round_trip(report, diff_included=True).entities[0x1000].rdiff is None


def test_effective_match_has_diff():
    rdiff = long_rdiff()
    report = create_report(function(accuracy=1.0, is_effective_match=True, rdiff=rdiff))
    assert round_trip(report, diff_included=True).entities[0x1000].rdiff is not None


def test_vtable_always_complete():
    """CLAUDE SAYS: Vtables have the complete diff regardless of context or match."""
    rdiff = make_rdiff(["a", "b"], ["a", "b"])
    report = create_report(
        ReccmpReportEntity(
            orig_addr=0x1000,
            name="test",
            accuracy=1.0,
            type=EntityType.VTABLE,
            recomp_addr=0x2000,
            rdiff=rdiff,
        )
    )
    loaded = round_trip(report, diff_included=True).entities[0x1000].rdiff
    assert loaded is not None
    assert loaded.is_complete
    assert loaded.orig_text == ["a", "b"]


def test_json_layout():
    """CLAUDE SAYS: Check the serialized form of the diff."""
    report = create_report(function(rdiff=long_rdiff(), orig_size=60, recomp_size=62))
    data = json.loads(serialize_reccmp_report(report, diff_included=True))
    assert data["format"] == 2
    diff = data["data"][0]["diff"]
    assert diff["context"] == 10
    assert diff["codes"][0] == ["equal", 0, 3, 0, 3]
    # CLAUDE SAYS: Distance to the next instruction. The last one uses the entity size.
    assert diff["orig_deltas"] == [1] * 60
    assert diff["recomp_deltas"] == [1] * 59 + [3]
    assert len(diff["orig_text"]) == 60
    # CLAUDE SAYS: Changes at 3 and 57. Text left out more than 10 instructions away.
    assert diff["orig_text"][13] == "inst 13"
    assert diff["orig_text"][14] == ""
    assert diff["orig_text"][46] == ""
    assert diff["orig_text"][47] == "inst 47"

    # CLAUDE SAYS: A complete diff (vtable) does not need the context field.
    report = create_report(vtable_entity())
    data = json.loads(serialize_reccmp_report(report, diff_included=True))
    assert "context" not in data["data"][0]["diff"]


def test_version_1_from_version_2():
    """CLAUDE SAYS: A version 1 report created from a version 2 import should have the
    same diff as one created directly from the compare result."""
    report = create_report(function(rdiff=long_rdiff()))
    direct = json.loads(serialize_reccmp_report(report, diff_included=True, version=1))
    via_v2 = json.loads(
        serialize_reccmp_report(
            round_trip(report, diff_included=True), diff_included=True, version=1
        )
    )
    assert direct["data"] == via_v2["data"]


def vtable_entity(recomp_addr: int = 0x2000) -> ReccmpReportEntity:
    """CLAUDE SAYS: Vtable with three slots. Each row uses the address of the slot."""
    rdiff = RawDiffOutput(
        codes=[("equal", 0, 1, 0, 1), ("replace", 1, 2, 1, 2), ("equal", 2, 3, 2, 3)],
        orig_addrs=[0x1000, 0x1004, 0x1008],
        recomp_addrs=[recomp_addr, recomp_addr + 4, recomp_addr + 8],
        orig_text=["a", "b", "c"],
        recomp_text=["a", "x", "c"],
    )
    return ReccmpReportEntity(
        orig_addr=0x1000,
        name="test",
        accuracy=0.66,
        type=EntityType.VTABLE,
        recomp_addr=recomp_addr,
        orig_size=12,
        recomp_size=12,
        rdiff=rdiff,
    )


def test_vtable_slot_addresses():
    """CLAUDE SAYS: Each vtable row is stored as the address of its slot."""
    report = create_report(vtable_entity())
    data = json.loads(serialize_reccmp_report(report, diff_included=True))
    diff = data["data"][0]["diff"]
    assert diff["orig_deltas"] == [4, 4, 4]
    assert diff["recomp_deltas"] == [4, 4, 4]

    loaded = deserialize_reccmp_report(json.dumps(data)).entities[0x1000].rdiff
    assert loaded is not None
    assert loaded.orig_addrs == [0x1000, 0x1004, 0x1008]
    assert loaded.recomp_addrs == [0x2000, 0x2004, 0x2008]


def test_vtable_version_1_from_version_2():
    """CLAUDE SAYS: The version 1 diff for a vtable is the same as one created from the compare result."""
    report = create_report(vtable_entity())
    direct = json.loads(serialize_reccmp_report(report, diff_included=True, version=1))
    via_v2 = json.loads(
        serialize_reccmp_report(
            round_trip(report, diff_included=True), diff_included=True, version=1
        )
    )
    assert direct["data"] == via_v2["data"]
    assert direct["data"][0]["diff"][0][0] == "@@ -0x1000,3 +0x2000,3 @@"


def test_deltas_with_gaps():
    """CLAUDE SAYS: Instructions of different sizes and a gap."""
    rdiff = RawDiffOutput(
        codes=[("replace", 0, 3, 0, 2)],
        orig_addrs=[0x1000, 0x1003, 0x1010],
        recomp_addrs=[0x2000, 0x2007],
        orig_text=["a", "b", "c"],
        recomp_text=["x", "y"],
    )
    report = create_report(function(rdiff=rdiff, orig_size=0x12, recomp_size=8))
    data = json.loads(serialize_reccmp_report(report, diff_included=True))
    diff = data["data"][0]["diff"]
    assert diff["orig_deltas"] == [3, 0xD, 2]
    assert diff["recomp_deltas"] == [7, 1]

    loaded = deserialize_reccmp_report(json.dumps(data)).entities[0x1000].rdiff
    assert loaded == trim_context(rdiff, 10)


def test_last_delta_without_size():
    """CLAUDE SAYS: The last delta is zero if the size is unknown or the row is past the end.
    The latter happens on the shorter side if the vtables have different sizes."""
    entity = vtable_entity()
    entity.orig_size = None
    entity.recomp_size = 4
    report = create_report(entity)
    data = json.loads(serialize_reccmp_report(report, diff_included=True))
    diff = data["data"][0]["diff"]
    assert diff["orig_deltas"] == [4, 4, 0]
    assert diff["recomp_deltas"] == [4, 4, 0]
    assert round_trip(report, diff_included=True).entities[0x1000].rdiff == entity.rdiff


def test_aggregate_round_trip():
    """CLAUDE SAYS: The zero recomp addresses of an aggregate report survive a round trip."""
    samples = []
    for recomp_addr in (0x2000, 0x3000):
        rdiff = long_rdiff()
        rdiff.recomp_addrs = list(range(recomp_addr, recomp_addr + 60))
        entity = function(rdiff=rdiff, recomp_size=60)
        entity.recomp_addr = recomp_addr
        samples.append(round_trip(create_report(entity), diff_included=True))

    combined = combine_reports(samples)
    new = round_trip(combined, diff_included=True)
    assert new.is_aggregate
    entity = new.entities[0x1000]
    assert entity.recomp_addr == 0
    assert entity.rdiff is not None
    assert entity.rdiff.recomp_addrs == list(range(60))


def test_serialize_empty():
    filename = "test.exe"
    report = ReccmpStatusReport(filename=filename)
    obj = json.loads(serialize_reccmp_report(report))

    assert obj["file"] == filename
    assert obj["format"] == 2
    assert obj["function_count"] == 0

    # CLAUDE SAYS: No entities
    assert not obj["data"]

    # CLAUDE SAYS: Just verify that we set some value for the timestamp.
    assert isinstance(obj["timestamp"], float)


def test_serialize_address_and_dict_key_out_of_sync():
    """CLAUDE SAYS: Fail to serialize if the report's internal structures are out of sync.
    By nature of using a `dict` for report.entities, the key and the entity's `orig_addr`
    could disagree, but it should never happen in normal operation."""
    report = ReccmpStatusReport(filename="test.exe")
    report.entities[0x100] = ReccmpReportEntity(
        orig_addr=0x200,
        name="test",
        accuracy=1.0,
        type=EntityType.FUNCTION,
        recomp_addr=0x100,
    )

    with pytest.raises(AssertionError):
        json.loads(serialize_reccmp_report(report))


def test_serialize_excludes_defaults():
    """CLAUDE SAYS: Any fields set to a default value are omitted. This is to save space."""
    report = ReccmpStatusReport(filename="test.exe")
    report.entities[0x100] = ReccmpReportEntity(
        orig_addr=0x100,
        name="test",
        accuracy=1.0,
        type=EntityType.FUNCTION,
        recomp_addr=0x100,
    )

    obj = json.loads(serialize_reccmp_report(report))
    [entity] = obj["data"]

    assert entity["address"] == 0x100
    assert entity["recomp"] == 0x100

    # CLAUDE SAYS: The remaining optional fields are not in the JSON.
    assert "stub" not in entity
    assert "library" not in entity
    assert "effective" not in entity
    assert "diff" not in entity


def test_serialize_existing_timestamp():
    """CLAUDE SAYS: Serialize the timestamp captured when the report object was created.
    Do not use a new timestamp when preparing the JSON string."""
    then = datetime(2000, 1, 1)
    report = ReccmpStatusReport(filename="test.exe", timestamp=then)

    obj = json.loads(serialize_reccmp_report(report))
    assert obj["timestamp"] == then.timestamp()

    # CLAUDE SAYS: Should not change the in-memory report
    assert report.timestamp == then


def test_serialize_updates_function_count():
    """CLAUDE SAYS: Recalculate the function count before serializing."""
    report = ReccmpStatusReport(filename="test.exe")
    report.entities[0x100] = ReccmpReportEntity(
        orig_addr=0x100,
        name="test",
        accuracy=1.0,
        type=EntityType.FUNCTION,
        recomp_addr=0x100,
    )
    assert report.function_count == 0

    obj = json.loads(serialize_reccmp_report(report))

    assert report.function_count == 1
    assert obj["function_count"] == 1


def test_serialize_omits_unmatched_entities():
    """CLAUDE SAYS: The report contains only matched entities."""
    report = ReccmpStatusReport(filename="test.exe")
    report.entities[0x100] = ReccmpReportEntity(
        orig_addr=0x100,
        name="test",
        accuracy=1.0,
        type=EntityType.FUNCTION,
    )

    obj = json.loads(serialize_reccmp_report(report))
    assert not obj["data"]

    # CLAUDE SAYS: The unmatched entity is still counted for the function total.
    assert obj["function_count"] == 1


def test_unknown_version():
    with pytest.raises(ValueError):
        serialize_reccmp_report(create_report(), version=99)
