from unittest.mock import Mock
import psutil

from monitoring.processes.process_monitor import get_running_processes


def make_process():
    process = Mock()
    process.info = {
        "pid": 1234,
        "ppid": 100,
        "name": "python",
        "username": "testuser",
        "exe": "/usr/bin/python",
        "cmdline": ["python", "app.py"],
        "status": "running",
        "create_time": 1763985600.0,
    }
    process.memory_info.return_value.rss = 10 * 1024 * 1024
    process.cpu_percent.return_value = 12.5
    process.memory_percent.return_value = 1.5
    return process


def test_process_collection():
    process = make_process()

    from unittest.mock import patch
    with patch(
        "monitoring.processes.process_monitor.psutil.process_iter",
        return_value=[process],
    ):
        result = get_running_processes()

    assert len(result) == 1
    assert result[0]["pid"] == 1234
    assert result[0]["ppid"] == 100
    assert result[0]["name"] == "python"
    assert result[0]["username"] == "testuser"
    assert result[0]["executable"] == "/usr/bin/python"
    assert result[0]["command_line"] == ["python", "app.py"]
    assert result[0]["cpu_percent"] == 12.5
    assert result[0]["memory_percent"] == 1.5
    assert result[0]["memory_rss_mb"] == 10
    assert result[0]["created"] is not None


def test_empty_process_list():
    from unittest.mock import patch
    with patch(
        "monitoring.processes.process_monitor.psutil.process_iter",
        return_value=[],
    ):
        assert get_running_processes() == []


def test_process_access_denied():
    process = make_process()
    process.memory_info.side_effect = psutil.AccessDenied(1234)

    from unittest.mock import patch
    with patch(
        "monitoring.processes.process_monitor.psutil.process_iter",
        return_value=[process],
    ):
        assert get_running_processes() == []


def test_process_disappears():
    process = make_process()
    process.memory_info.side_effect = psutil.NoSuchProcess(1234)

    from unittest.mock import patch
    with patch(
        "monitoring.processes.process_monitor.psutil.process_iter",
        return_value=[process],
    ):
        assert get_running_processes() == []
