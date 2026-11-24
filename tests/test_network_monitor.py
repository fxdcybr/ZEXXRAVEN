
import socket
from collections import namedtuple
from unittest.mock import patch

from monitoring.network.connection_monitor import (
    get_process_info,
    normalize_address,
    identify_protocol,
    identify_ip_version,
    normalize_connection,
    get_network_connections,
)


Address = namedtuple("Address", ["ip", "port"])
Connection = namedtuple(
    "Connection",
    ["pid", "type", "family", "laddr", "raddr", "status"],
)


def make_raw_connection(
    pid=1234,
    protocol=socket.SOCK_STREAM,
    family=socket.AF_INET,
    local=("192.168.1.10", 50000),
    remote=("8.8.8.8", 443),
    status="ESTABLISHED",
):
    return Connection(
        pid=pid,
        type=protocol,
        family=family,
        laddr=Address(*local) if local else None,
        raddr=Address(*remote) if remote else None,
        status=status,
    )


def test_normalize_address():
    result = normalize_address(Address("192.168.1.10", 443))
    assert result == {"ip": "192.168.1.10", "port": 443}


def test_normalize_empty_address():
    assert normalize_address(None) is None


def test_identify_tcp():
    connection = make_raw_connection(protocol=socket.SOCK_STREAM)
    assert identify_protocol(connection) == "TCP"


def test_identify_udp():
    connection = make_raw_connection(protocol=socket.SOCK_DGRAM)
    assert identify_protocol(connection) == "UDP"


def test_identify_unknown_protocol():
    connection = make_raw_connection(protocol=999)
    assert identify_protocol(connection) == "Unknown"


def test_identify_ipv4():
    connection = make_raw_connection(family=socket.AF_INET)
    assert identify_ip_version(connection) == "IPv4"


def test_identify_ipv6():
    connection = make_raw_connection(family=socket.AF_INET6)
    assert identify_ip_version(connection) == "IPv6"


def test_identify_unknown_ip_version():
    connection = make_raw_connection(family=999)
    assert identify_ip_version(connection) == "Unknown"


def test_normalize_connection():
    raw = make_raw_connection()
    process = {"pid": 1234, "name": "python", "exe": "/usr/bin/python", "username": "test"}

    result = normalize_connection(raw, "2026-11-24T12:00:00+00:00", {1234: process})

    assert result["protocol"] == "TCP"
    assert result["ip_version"] == "IPv4"
    assert result["local_address"]["port"] == 50000
    assert result["remote_address"]["port"] == 443
    assert result["process"] == process


def test_normalize_connection_without_remote_address():
    raw = make_raw_connection(remote=None, status="LISTEN")
    result = normalize_connection(raw, "timestamp", {1234: None})

    assert result["remote_address"] is None
    assert result["status"] == "LISTEN"


def test_process_info_without_pid():
    assert get_process_info(None) is None


@patch("monitoring.network.connection_monitor.psutil.Process")
def test_process_info_success(mock_process):
    mock_process.return_value.name.return_value = "python"
    mock_process.return_value.exe.return_value = "/usr/bin/python"
    mock_process.return_value.username.return_value = "test"

    result = get_process_info(1234)

    assert result == {
        "pid": 1234,
        "name": "python",
        "exe": "/usr/bin/python",
        "username": "test",
    }


@patch("monitoring.network.connection_monitor.psutil.Process")
def test_process_info_failure(mock_process):
    import psutil

    mock_process.side_effect = psutil.AccessDenied(1234)

    result = get_process_info(1234)

    assert result == {
        "pid": 1234,
        "name": None,
        "exe": None,
        "username": None,
    }


@patch("monitoring.network.connection_monitor.psutil.net_connections")
def test_network_collection_success(mock_connections):
    mock_connections.return_value = [make_raw_connection()]

    with patch(
        "monitoring.network.connection_monitor.get_process_info",
        return_value={"pid": 1234, "name": "python", "exe": None, "username": "test"},
    ):
        result = get_network_connections()

    assert result["count"] == 1
    assert len(result["connections"]) == 1
    assert result["errors"] == []


@patch("monitoring.network.connection_monitor.psutil.net_connections")
def test_network_collection_failure(mock_connections):
    import psutil

    mock_connections.side_effect = psutil.AccessDenied()

    result = get_network_connections()

    assert result["connections"] == []
    assert result["count"] == 0
    assert len(result["errors"]) == 1


@patch("monitoring.network.connection_monitor.psutil.net_connections")
def test_process_information_cached(mock_connections):
    mock_connections.return_value = [
        make_raw_connection(pid=1234),
        make_raw_connection(pid=1234, remote=("1.1.1.1", 443)),
    ]

    with patch(
        "monitoring.network.connection_monitor.get_process_info",
        return_value={"pid": 1234, "name": "python", "exe": None, "username": "test"},
    ) as mock_process_info:
        result = get_network_connections()

    assert result["count"] == 2
    mock_process_info.assert_called_once_with(1234)


@patch("monitoring.network.connection_monitor.psutil.net_connections")
def test_malformed_connection_is_skipped(mock_connections):
    mock_connections.return_value = [
        make_raw_connection(),
        object(),
    ]

    with patch(
        "monitoring.network.connection_monitor.get_process_info",
        return_value=None,
    ):
        result = get_network_connections()

    assert result["count"] == 1
    assert len(result["errors"]) == 1
