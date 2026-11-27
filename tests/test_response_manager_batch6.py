import json
import os
import signal
from pathlib import Path
from unittest.mock import Mock

import pytest

from database.db import get_connection
from response import response_manager as manager


def test_confirmation_required_for_all_actions():
    with pytest.raises(ValueError, match="confirmation"):
        manager.terminate_process(999, confirm=False)
    with pytest.raises(ValueError, match="confirmation"):
        manager.quarantine_file("/tmp/example", confirm=False)
    with pytest.raises(ValueError, match="confirmation"):
        manager.block_network_ip("192.0.2.1", confirm=False)


def test_terminate_process_sends_sigterm(monkeypatch):
    calls = []
    monkeypatch.setattr(manager.os, "name", "posix")
    monkeypatch.setattr(manager.os, "kill", lambda pid, sig: calls.append((pid, sig)))
    monkeypatch.setattr(manager.os, "getpid", lambda: 100)
    result = manager.terminate_process(321, confirm=True)
    assert calls == [(321, signal.SIGTERM)]
    assert result["result"] == "Success"


def test_terminate_rejects_invalid_and_self_pid(monkeypatch):
    monkeypatch.setattr(manager.os, "name", "posix")
    monkeypatch.setattr(manager.os, "getpid", lambda: 100)
    with pytest.raises(ValueError):
        manager.terminate_process(1, confirm=True)
    with pytest.raises(ValueError, match="own process"):
        manager.terminate_process(100, confirm=True)


def test_quarantine_and_restore_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEXXRAVEN_QUARANTINE_DIR", str(tmp_path / "vault"))
    original = tmp_path / "sample.txt"
    original.write_text("malware-like test fixture", encoding="utf-8")
    original.chmod(0o640)
    quarantined = manager.quarantine_file(str(original), confirm=True)
    stored = Path(quarantined["quarantine_path"])
    assert not original.exists()
    assert stored.exists()
    assert stored.read_text(encoding="utf-8") == "malware-like test fixture"
    restored = manager.restore_quarantined_file(quarantined["action_id"], confirm=True)
    assert restored["result"] == "Success"
    assert original.read_text(encoding="utf-8") == "malware-like test fixture"
    assert not stored.exists()


def test_quarantine_refuses_symlinks(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("safe", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"Symlink creation is unavailable in this environment: {error}")
    with pytest.raises(ValueError, match="Symbolic"):
        manager.quarantine_file(str(link), confirm=True)


def test_restore_refuses_overwrite(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEXXRAVEN_QUARANTINE_DIR", str(tmp_path / "vault"))
    original = tmp_path / "sample.txt"
    original.write_text("one", encoding="utf-8")
    result = manager.quarantine_file(str(original), confirm=True)
    original.write_text("replacement", encoding="utf-8")
    with pytest.raises(FileExistsError):
        manager.restore_quarantined_file(result["action_id"], confirm=True)
    assert original.read_text(encoding="utf-8") == "replacement"


def test_network_block_uses_argument_list_and_audits(monkeypatch):
    monkeypatch.setattr(manager.os, "name", "posix")
    monkeypatch.setattr(manager.shutil, "which", lambda name: "/usr/sbin/iptables")
    called = {}
    def fake_run(command, **kwargs):
        called["command"] = command
        called["kwargs"] = kwargs
        return Mock(returncode=0, stderr="", stdout="")
    monkeypatch.setattr(manager.subprocess, "run", fake_run)
    result = manager.block_network_ip("198.51.100.7", confirm=True)
    assert called["command"] == ["/usr/sbin/iptables", "-I", "OUTPUT", "-d", "198.51.100.7", "-j", "DROP"]
    assert result["result"] == "Success"


def test_network_block_rejects_invalid_ip():
    with pytest.raises(ValueError):
        manager.block_network_ip("not-an-ip", confirm=True)


def test_network_unblock_uses_delete_rule(monkeypatch):
    monkeypatch.setattr(manager.os, "name", "posix")
    monkeypatch.setattr(manager.shutil, "which", lambda name: "/usr/sbin/iptables")
    captured = {}
    monkeypatch.setattr(manager.subprocess, "run", lambda command, **kwargs: (captured.setdefault("command", command) or Mock(returncode=0, stderr="", stdout="")))
    # Use a normal result object; the command itself is asserted below.
    class Result:
        returncode = 0
        stderr = ""
        stdout = ""
    monkeypatch.setattr(manager.subprocess, "run", lambda command, **kwargs: (captured.update(command=command) or Result()))
    result = manager.block_network_ip("198.51.100.7", confirm=True, unblock=True)
    assert captured["command"][1] == "-D"
    assert result["action"] == "network_unblock"


def test_response_action_history_is_readable():
    actions = manager.get_response_actions(limit=10)
    assert isinstance(actions, list)
    if actions:
        assert "details" in actions[0]
