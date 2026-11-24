import pytest

from detection.network_rules import (
    analyze_network_connection,
    analyze_network_connections,
    normalize_process_name,
)


def make_connection(
    process_name="chrome.exe",
    executable="C:/Program Files/Chrome/chrome.exe",
    remote_port=443,
    local_ip="192.168.1.10",
    local_port=50000,
    status="ESTABLISHED",
    remote_ip="8.8.8.8",
):
    return {
        "timestamp": "2026-11-24T12:00:00+00:00",
        "protocol": "TCP",
        "ip_version": "IPv4",
        "local_address": {"ip": local_ip, "port": local_port},
        "remote_address": (
            {"ip": remote_ip, "port": remote_port}
            if remote_ip is not None else None
        ),
        "status": status,
        "process": {
            "pid": 1234,
            "name": process_name,
            "exe": executable,
            "username": "testuser",
        },
    }


def get_rule_ids(connection):
    return {
        finding["rule_id"]
        for finding in analyze_network_connection(connection)
    }


def test_normal_connection():
    assert analyze_network_connection(make_connection()) == []


@pytest.mark.parametrize("name", ["ncat.exe", "nc", "socat", "chisel"])
def test_high_risk_tool(name):
    assert "NET-001" in get_rule_ids(
        make_connection(process_name=name)
    )


def test_contextual_tool():
    assert "NET-002" in get_rule_ids(
        make_connection(process_name="AnyDesk.exe")
    )


def test_scanning_tool():
    assert "NET-003" in get_rule_ids(
        make_connection(process_name="nmap")
    )


def test_packet_analysis_tool():
    assert "NET-004" in get_rule_ids(
        make_connection(process_name="wireshark")
    )


def test_mining_tool():
    assert "NET-005" in get_rule_ids(
        make_connection(process_name="xmrig")
    )


def test_suspicious_remote_port():
    findings = analyze_network_connection(
        make_connection(remote_port=4444)
    )
    finding = next(f for f in findings if f["rule_id"] == "NET-006")
    assert finding["severity"] == "Low"


def test_common_alternate_port_not_flagged():
    assert "NET-006" not in get_rule_ids(
        make_connection(remote_port=8443)
    )


def test_normal_https_port_not_flagged():
    assert "NET-006" not in get_rule_ids(
        make_connection(remote_port=443)
    )


@pytest.mark.parametrize(
    "path",
    [
        "C:/Users/test/AppData/Local/Temp/payload.exe",
        "C:/Users/Public/payload.exe",
        "/tmp/payload",
        "/dev/shm/payload",
    ],
)
def test_suspicious_executable_path(path):
    assert "NET-007" in get_rule_ids(
        make_connection(executable=path)
    )


@pytest.mark.parametrize(
    "path",
    [
        "C:/Users/test/Downloads/tool.exe",
        "C:/Users/test/Desktop/tool.exe",
        "C:/Users/test/AppData/Roaming/tool.exe",
        "/home/test/.config/tool",
        "/home/test/.local/bin/tool",
    ],
)
def test_normal_user_directory_not_flagged(path):
    assert "NET-007" not in get_rule_ids(
        make_connection(executable=path)
    )


def test_unusual_listener():
    connection = make_connection(
        remote_port=None,
        local_ip="0.0.0.0",
        local_port=4444,
        status="LISTEN",
        remote_ip=None,
    )
    assert "NET-008" in get_rule_ids(connection)


def test_ipv6_unusual_listener():
    connection = make_connection(
        remote_port=None,
        local_ip="::",
        local_port=45678,
        status="LISTEN",
        remote_ip=None,
    )
    assert "NET-008" in get_rule_ids(connection)


def test_common_listener_not_flagged():
    connection = make_connection(
        remote_port=None,
        local_ip="0.0.0.0",
        local_port=443,
        status="LISTEN",
        remote_ip=None,
    )
    assert "NET-008" not in get_rule_ids(connection)


def test_non_wildcard_listener_not_flagged():
    connection = make_connection(
        remote_port=None,
        local_ip="127.0.0.1",
        local_port=45678,
        status="LISTEN",
        remote_ip=None,
    )
    assert "NET-008" not in get_rule_ids(connection)


def test_service_process_mismatch():
    connection = make_connection(
        process_name="random.exe",
        local_ip="0.0.0.0",
        local_port=22,
        status="LISTEN",
        remote_port=None,
        remote_ip=None,
    )
    assert "NET-009" in get_rule_ids(connection)


def test_expected_service_process():
    connection = make_connection(
        process_name="sshd",
        local_ip="0.0.0.0",
        local_port=22,
        status="LISTEN",
        remote_port=None,
        remote_ip=None,
    )
    assert "NET-009" not in get_rule_ids(connection)


def test_windows_service_process_normalization():
    connection = make_connection(
        process_name="svchost.exe",
        local_ip="0.0.0.0",
        local_port=3389,
        status="LISTEN",
        remote_port=None,
        remote_ip=None,
    )
    assert "NET-009" not in get_rule_ids(connection)


def test_missing_process_information():
    connection = make_connection()
    connection["process"] = None
    assert analyze_network_connection(connection) == []


def test_missing_executable_path():
    connection = make_connection(executable=None)
    assert "NET-007" not in get_rule_ids(connection)


def test_multiple_findings():
    connection = make_connection(
        process_name="ncat.exe",
        executable="C:/Users/test/AppData/Local/Temp/ncat.exe",
        remote_port=4444,
    )
    rule_ids = get_rule_ids(connection)
    assert {"NET-001", "NET-006", "NET-007"}.issubset(rule_ids)


def test_batch_analysis():
    connections = [
        make_connection(),
        make_connection(process_name="ncat.exe", remote_port=4444),
    ]
    findings = analyze_network_connections(connections)
    assert isinstance(findings, list)
    assert len(findings) >= 2
    assert any(f["rule_id"] == "NET-001" for f in findings)


def test_finding_structure():
    findings = analyze_network_connection(
        make_connection(remote_port=4444)
    )
    finding = next(f for f in findings if f["rule_id"] == "NET-006")

    assert finding["title"]
    assert finding["severity"]
    assert finding["description"]
    assert finding["source"] == "Network Monitoring"
    assert finding["category"]
    assert finding["evidence"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ncat.exe", "ncat"),
        ("C:\\Tools\\ncat.exe", "ncat"),
        ("/usr/bin/ncat", "ncat"),
        ("  SSHD  ", "sshd"),
        (None, ""),
    ],
)
def test_normalize_process_name(value, expected):
    assert normalize_process_name(value) == expected
