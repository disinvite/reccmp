"""Testing how the daemon responds to file watcher events."""

import asyncio
import contextlib
import threading
from collections.abc import Callable
from pathlib import Path
from unittest.mock import Mock, patch
import pytest
from reccmp.project.common import (
    RECCMP_BUILD_CONFIG,
    RECCMP_PROJECT_CONFIG,
    RECCMP_USER_CONFIG,
)
from reccmp.project.config import (
    BuildFile,
    BuildFileTarget,
    Hash,
    ProjectFile,
    ProjectFileTarget,
    UserFile,
    UserFileTarget,
)
from reccmp.project.detect import RecCmpProject
from reccmp.remote.server import DaemonApp, DaemonStatus
from reccmp.remote.watch import WatchEvent
from .constants import LEGO1_SHA256


@pytest.fixture(name="daemon")
def fixture_daemon(tmp_path: Path) -> DaemonApp:
    project_path = tmp_path / "project"
    project_path.mkdir()
    build_path = tmp_path / "build"
    build_path.mkdir()

    ProjectFile(
        targets={
            "ISLE": ProjectFileTarget(
                filename="ISLE.EXE",
                source_root=(Path("src"),),
                hash=Hash(sha256=LEGO1_SHA256),
            )
        }
    ).write_file(project_path / RECCMP_PROJECT_CONFIG)
    UserFile(targets={"ISLE": UserFileTarget(path=Path("ISLE.EXE"))}).write_file(
        project_path / RECCMP_USER_CONFIG
    )
    BuildFile(
        project=project_path,
        targets={"ISLE": BuildFileTarget(path=Path("ISLE.EXE"), pdb=Path("ISLE.PDB"))},
    ).write_file(build_path / RECCMP_BUILD_CONFIG)

    project = RecCmpProject.from_directory(build_path, alert=False)
    return DaemonApp(project, project.get("ISLE"))


def send(daemon: DaemonApp, *events: WatchEvent):
    for event in events:
        daemon.handle_watch_event(event)


def pending_reccmp(daemon: DaemonApp) -> bool:
    """CLAUDE SAYS: Has the daemon requested a reccmp run that the worker has not taken yet?"""
    return daemon.reccmp_requested.is_set()


def finish_reccmp(daemon: DaemonApp):
    """Assert that a reccmp run was started, and then finish it.
    We can't run the real reccmp worker because we don't have valid artifacts."""
    assert daemon.status is DaemonStatus.BUILDING
    daemon.reccmp_requested.clear()


def start_current(daemon: DaemonApp):
    """Assert that the daemon came online with a newly recompiled build."""
    assert not pending_reccmp(daemon)
    send(daemon, WatchEvent.BUILD_CURRENT)
    finish_reccmp(daemon)
    assert daemon.status is DaemonStatus.READY


def start_stale(daemon: DaemonApp):
    """Assert that the daemon came online with an out of date build."""
    assert not pending_reccmp(daemon)
    send(daemon, WatchEvent.BUILD_STALE)
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_code_change_during_cooldown_drops_recompile(daemon: DaemonApp):
    """A code change after the artifacts are written makes the recompile out of date."""
    start_current(daemon)
    send(
        daemon,
        WatchEvent.ARTIFACT_CHANGED,
        WatchEvent.BUILD_STALE,
        WatchEvent.BUILD_CURRENT,
    )
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_data_change_while_stale_is_dropped(daemon: DaemonApp):
    """Should ignore metadata changes while the build is stale."""
    start_stale(daemon)
    send(daemon, WatchEvent.DATA_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_data_change_during_cooldown_is_dropped(daemon: DaemonApp):
    """Should ignore metadata changes when we are waiting for a recompile."""
    start_current(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED, WatchEvent.DATA_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_config_failure_drops_other_events(daemon: DaemonApp):
    """Should not react to events while the target config is invalid."""
    start_current(daemon)
    send(
        daemon,
        WatchEvent.CONFIG_FAILED,
        WatchEvent.BUILD_STALE,
        WatchEvent.ARTIFACT_CHANGED,
        WatchEvent.BUILD_CURRENT,
        WatchEvent.DATA_CHANGED,
    )
    assert daemon.status is DaemonStatus.FAILED
    assert not pending_reccmp(daemon)

    send(daemon, WatchEvent.CONFIG_CHANGED, WatchEvent.BUILD_CURRENT)
    assert daemon.status is DaemonStatus.BUILDING


def test_config_change_takes_staleness_from_restart(daemon: DaemonApp):
    """A config change clears the stale state left by an earlier code change."""
    start_stale(daemon)
    send(daemon, WatchEvent.CONFIG_CHANGED, WatchEvent.BUILD_CURRENT)
    finish_reccmp(daemon)
    assert daemon.status is DaemonStatus.READY


def test_artifact_write_makes_results_stale(daemon: DaemonApp):
    """Results are stale while the exe and pdb are being written."""
    start_current(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED)
    assert daemon.status is DaemonStatus.STALE


def test_code_change_makes_results_stale(daemon: DaemonApp):
    start_current(daemon)
    send(daemon, WatchEvent.BUILD_STALE)
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_recompile_after_code_change_runs_reccmp(daemon: DaemonApp):
    start_stale(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED, WatchEvent.BUILD_CURRENT)
    assert pending_reccmp(daemon)


def test_data_change_runs_reccmp(daemon: DaemonApp):
    start_current(daemon)
    send(daemon, WatchEvent.DATA_CHANGED)
    assert pending_reccmp(daemon)


def test_config_change_waits_for_the_build_state(daemon: DaemonApp):
    """CLAUDE SAYS: A config change does not run reccmp until the watcher reports
    the build as current."""
    start_current(daemon)
    send(daemon, WatchEvent.CONFIG_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not pending_reccmp(daemon)


def test_config_failure(daemon: DaemonApp):
    start_current(daemon)
    daemon.watcher.error = "Traceback"
    send(daemon, WatchEvent.CONFIG_FAILED)
    assert daemon.status is DaemonStatus.FAILED
    assert daemon.error == "Traceback"


@contextlib.asynccontextmanager
async def reccmp_worker(daemon: DaemonApp):
    """CLAUDE SAYS: Runs the real reccmp worker inside the block."""
    worker = asyncio.create_task(daemon.reccmp_worker())
    try:
        yield
    finally:
        worker.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await worker


async def until(predicate: Callable[[], bool]):
    """CLAUDE SAYS: Polls until the predicate holds, the way a client polls the daemon."""
    async with asyncio.timeout(5):
        while not predicate():
            await asyncio.sleep(0.01)


async def settle(daemon: DaemonApp):
    """CLAUDE SAYS: Waits until no reccmp run is pending or in progress."""
    await until(lambda: daemon.status is not DaemonStatus.BUILDING)


def test_reccmp_failure_until_next_run(daemon: DaemonApp):
    """CLAUDE SAYS: A failed reccmp run is a failure until a run succeeds."""

    async def scenario(from_target: Mock):
        async with reccmp_worker(daemon):
            send(daemon, WatchEvent.BUILD_CURRENT)
            await settle(daemon)
            assert daemon.status is DaemonStatus.FAILED
            assert daemon.error is not None and "reccmp failed" in daemon.error

            from_target.side_effect = None
            daemon.rerun()
            await settle(daemon)
            assert daemon.status is DaemonStatus.READY

    with patch(
        "reccmp.remote.server.Compare.from_target",
        side_effect=RuntimeError("reccmp failed"),
    ) as from_target:
        asyncio.run(scenario(from_target))


def test_code_change_after_reccmp_failure_is_stale(daemon: DaemonApp):
    """CLAUDE SAYS: A code change after a failed reccmp run makes the results stale,
    because the recompile will run reccmp again."""

    async def scenario():
        async with reccmp_worker(daemon):
            send(daemon, WatchEvent.BUILD_CURRENT)
            await settle(daemon)
            assert daemon.status is DaemonStatus.FAILED

            send(daemon, WatchEvent.BUILD_STALE)
            assert daemon.status is DaemonStatus.STALE

    with patch(
        "reccmp.remote.server.Compare.from_target",
        side_effect=RuntimeError("reccmp failed"),
    ):
        asyncio.run(scenario())


def test_rerun_after_code_change_is_ready(daemon: DaemonApp):
    start_stale(daemon)
    daemon.rerun()
    finish_reccmp(daemon)
    assert daemon.status is DaemonStatus.READY


def test_rerun_after_partial_write_is_ready(daemon: DaemonApp):
    """CLAUDE SAYS: A rerun gives results for an exe and pdb that never
    settled into a recompile."""
    start_current(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    daemon.rerun()
    finish_reccmp(daemon)
    assert daemon.status is DaemonStatus.READY


def test_watcher_crash_is_a_failure(daemon: DaemonApp):
    """CLAUDE SAYS: An error that stops the file watcher is a failure."""

    async def crash():
        yield WatchEvent.BUILD_CURRENT
        raise RuntimeError("watcher crashed")

    with patch.object(daemon.watcher, "events", crash):
        asyncio.run(daemon.watch_worker())

    assert daemon.status is DaemonStatus.FAILED
    assert daemon.error is not None and "watcher crashed" in daemon.error


def test_config_change_switches_target(daemon: DaemonApp, tmp_path: Path):
    """CLAUDE SAYS: After a config change, reccmp compares the files of the reloaded target."""
    BuildFile(
        project=tmp_path / "project",
        targets={"ISLE": BuildFileTarget(path=Path("ISLE.EXE"), pdb=Path("ISLE2.PDB"))},
    ).write_file(tmp_path / "build" / RECCMP_BUILD_CONFIG)

    event = daemon.watcher.reload()
    assert event is WatchEvent.CONFIG_CHANGED

    async def scenario():
        async with reccmp_worker(daemon):
            send(daemon, event, WatchEvent.BUILD_CURRENT)
            await settle(daemon)

    with patch("reccmp.remote.server.Compare.from_target") as from_target:
        asyncio.run(scenario())

    assert from_target.call_args.args[0].recompiled_pdb.name == "ISLE2.PDB"


def test_data_change_after_reccmp_failure_runs_reccmp(daemon: DaemonApp):
    """CLAUDE SAYS: A data source change retries a failed reccmp run."""

    async def scenario():
        async with reccmp_worker(daemon):
            send(daemon, WatchEvent.BUILD_CURRENT)
            await settle(daemon)
            assert daemon.status is DaemonStatus.FAILED

            send(daemon, WatchEvent.DATA_CHANGED)
            await settle(daemon)

    with patch(
        "reccmp.remote.server.Compare.from_target",
        side_effect=RuntimeError("reccmp failed"),
    ) as from_target:
        asyncio.run(scenario())

    assert from_target.call_count == 2


def test_recompile_during_reccmp_run_runs_reccmp_again(daemon: DaemonApp):
    """CLAUDE SAYS: A recompile that finishes during a reccmp run starts another run."""
    allowed = threading.Event()

    async def scenario():
        async with reccmp_worker(daemon):
            send(daemon, WatchEvent.BUILD_CURRENT)
            await until(lambda: daemon.reccmp_running)

            send(
                daemon,
                WatchEvent.BUILD_STALE,
                WatchEvent.ARTIFACT_CHANGED,
                WatchEvent.BUILD_CURRENT,
            )
            allowed.set()
            await settle(daemon)

    with patch(
        "reccmp.remote.server.Compare.from_target",
        side_effect=lambda _target: allowed.wait(timeout=5),
    ) as from_target:
        asyncio.run(scenario())

    assert from_target.call_count == 2
