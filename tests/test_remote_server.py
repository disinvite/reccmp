"""Tests for how the daemon responds to file watcher events."""

import asyncio
from pathlib import Path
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


def start_current(daemon: DaemonApp):
    """CLAUDE SAYS: Brings the daemon to READY, so a test can show that its
    events moved the daemon away from it."""
    send(daemon, WatchEvent.BUILD_CURRENT)
    # CLAUDE SAYS: Stand in for the reset worker finishing.
    daemon.reset_requested.clear()
    assert daemon.status is DaemonStatus.READY


def start_stale(daemon: DaemonApp):
    """CLAUDE SAYS: Brings the daemon from READY to stale by a code change."""
    start_current(daemon)
    send(daemon, WatchEvent.BUILD_STALE)
    assert daemon.status is DaemonStatus.STALE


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
    assert not daemon.reset_requested.is_set()


def test_data_change_while_stale_is_dropped(daemon: DaemonApp):
    """A data change is dropped while the build is stale."""
    start_stale(daemon)
    send(daemon, WatchEvent.DATA_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not daemon.reset_requested.is_set()


def test_data_change_during_cooldown_is_dropped(daemon: DaemonApp):
    """A data change is dropped while a recompile is pending."""
    start_current(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED, WatchEvent.DATA_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not daemon.reset_requested.is_set()


def test_config_failure_drops_other_events(daemon: DaemonApp):
    """CLAUDE SAYS: After a config failure only a config change leaves the failed state."""
    send(
        daemon,
        WatchEvent.CONFIG_FAILED,
        WatchEvent.BUILD_STALE,
        WatchEvent.ARTIFACT_CHANGED,
        WatchEvent.BUILD_CURRENT,
        WatchEvent.DATA_CHANGED,
    )
    assert daemon.status is DaemonStatus.FAILED
    assert not daemon.reset_requested.is_set()

    send(daemon, WatchEvent.CONFIG_CHANGED, WatchEvent.BUILD_CURRENT)
    assert daemon.status is DaemonStatus.BUILDING


def test_config_change_takes_staleness_from_restart(daemon: DaemonApp):
    """A config change clears the stale state left by an earlier code change."""
    send(
        daemon,
        WatchEvent.BUILD_STALE,
        WatchEvent.CONFIG_CHANGED,
        WatchEvent.BUILD_CURRENT,
    )
    # CLAUDE SAYS: Stand in for the reset worker finishing.
    daemon.reset_requested.clear()
    assert daemon.status is DaemonStatus.READY


def test_artifact_write_makes_results_stale(daemon: DaemonApp):
    """Results are stale while the exe and pdb are being written."""
    start_current(daemon)
    daemon.handle_watch_event(WatchEvent.ARTIFACT_CHANGED)
    assert daemon.status is DaemonStatus.STALE


def test_code_change_makes_results_stale(daemon: DaemonApp):
    start_current(daemon)
    daemon.handle_watch_event(WatchEvent.BUILD_STALE)
    assert daemon.status is DaemonStatus.STALE
    assert not daemon.reset_requested.is_set()


def test_recompile_after_code_change_resets(daemon: DaemonApp):
    daemon.handle_watch_event(WatchEvent.BUILD_STALE)
    daemon.handle_watch_event(WatchEvent.ARTIFACT_CHANGED)
    daemon.handle_watch_event(WatchEvent.BUILD_CURRENT)
    assert daemon.reset_requested.is_set()


def test_data_change_resets(daemon: DaemonApp):
    daemon.handle_watch_event(WatchEvent.BUILD_CURRENT)
    daemon.reset_requested.clear()
    daemon.handle_watch_event(WatchEvent.DATA_CHANGED)
    assert daemon.reset_requested.is_set()


def test_config_change_waits_for_the_build_state(daemon: DaemonApp):
    """CLAUDE SAYS: A config change does not reset until the watcher reports
    the build as current."""
    start_current(daemon)
    daemon.handle_watch_event(WatchEvent.CONFIG_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    assert not daemon.reset_requested.is_set()


def test_startup_resets_on_current_build(daemon: DaemonApp):
    """CLAUDE SAYS: The first reset waits for the watcher to report the build
    as current."""
    assert not daemon.reset_requested.is_set()
    daemon.handle_watch_event(WatchEvent.BUILD_CURRENT)
    assert daemon.reset_requested.is_set()


def test_config_failure(daemon: DaemonApp):
    daemon.watcher.error = "Traceback"
    daemon.handle_watch_event(WatchEvent.CONFIG_FAILED)
    assert daemon.status is DaemonStatus.FAILED
    assert daemon.error == "Traceback"


async def run_reset(daemon: DaemonApp):
    """CLAUDE SAYS: Runs the reset worker until one requested reset finishes."""
    loop = asyncio.get_running_loop()
    daemon.request_reset()
    worker = asyncio.create_task(daemon.reset_worker())
    await asyncio.sleep(0)
    await loop.run_in_executor(daemon.executor, lambda: None)
    await asyncio.sleep(0)
    worker.cancel()
    await worker


def test_reset_failure_until_next_reset(daemon: DaemonApp):
    """CLAUDE SAYS: A failed reset is a failure until a reset succeeds."""

    def fail():
        raise RuntimeError("reset failed")

    async def scenario():
        daemon.reset = fail  # type: ignore[method-assign]
        start_current(daemon)
        await run_reset(daemon)
        assert daemon.status is DaemonStatus.FAILED
        assert daemon.error is not None and "reset failed" in daemon.error

        daemon.reset = lambda: None  # type: ignore[method-assign]
        await run_reset(daemon)
        assert daemon.error is None

    asyncio.run(scenario())


def test_code_change_after_reset_failure_is_stale(daemon: DaemonApp):
    """CLAUDE SAYS: A code change after a failed reset makes the results stale,
    because the recompile will reset again."""

    def fail():
        raise RuntimeError("reset failed")

    async def scenario():
        daemon.reset = fail  # type: ignore[method-assign]
        start_current(daemon)
        await run_reset(daemon)
        assert daemon.status is DaemonStatus.FAILED
        send(daemon, WatchEvent.BUILD_STALE)
        assert daemon.status is DaemonStatus.STALE

    asyncio.run(scenario())


def test_rerun_after_code_change_is_ready(daemon: DaemonApp):
    start_stale(daemon)
    daemon.rerun()
    assert daemon.reset_requested.is_set()
    daemon.reset_requested.clear()
    assert daemon.status is DaemonStatus.READY


def test_rerun_after_partial_write_is_ready(daemon: DaemonApp):
    """CLAUDE SAYS: A rerun gives results for an exe and pdb that never
    settled into a recompile."""
    start_current(daemon)
    send(daemon, WatchEvent.ARTIFACT_CHANGED)
    assert daemon.status is DaemonStatus.STALE
    daemon.rerun()
    assert daemon.reset_requested.is_set()
    daemon.reset_requested.clear()
    assert daemon.status is DaemonStatus.READY


def test_watcher_crash_is_a_failure(daemon: DaemonApp):
    """CLAUDE SAYS: An error that stops the file watcher is a failure."""

    async def crash():
        yield WatchEvent.BUILD_CURRENT
        raise RuntimeError("watcher crashed")

    daemon.watcher.events = crash  # type: ignore[method-assign]
    asyncio.run(daemon.watch_worker())
    assert daemon.status is DaemonStatus.FAILED
    assert daemon.error is not None and "watcher crashed" in daemon.error


def test_config_failure_during_reset(daemon: DaemonApp):
    """A config failure during a reset is still a failure after the reset finishes."""
    daemon.watcher.error = "Traceback"
    daemon.reset = lambda: daemon.handle_watch_event(  # type: ignore[method-assign]
        WatchEvent.CONFIG_FAILED
    )

    async def scenario():
        loop = asyncio.get_running_loop()
        daemon.request_reset()
        worker = asyncio.create_task(daemon.reset_worker())
        await asyncio.sleep(0)
        # The executor has one thread, so this waits for the reset.
        await loop.run_in_executor(daemon.executor, lambda: None)
        await asyncio.sleep(0)
        worker.cancel()
        await worker

    asyncio.run(scenario())
    assert daemon.status is DaemonStatus.FAILED
    assert daemon.error == "Traceback"
