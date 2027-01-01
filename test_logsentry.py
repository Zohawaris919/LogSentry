
from datetime import datetime, timedelta
from logsentry import detect_suspicious_ips, detect_password_spraying


def test_five_failures_within_two_minutes():

    records = []

    for i in range(5):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(seconds=i * 30),
            "username": f"user{i}",
            "ip": "192.168.1.50",
            "status": "FAILED"
        })

    result = detect_suspicious_ips(records)

    assert result == ["192.168.1.50"]


def test_five_failures_spread_over_one_hour():

    records = []

    for i in range(5):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(minutes=i * 15),
            "username": f"user{i}",
            "ip": "192.168.1.60",
            "status": "FAILED"
        })

    result = detect_suspicious_ips(records)

    assert result == []


def test_four_failures_within_two_minutes():

    records = []

    for i in range(4):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(seconds=i * 30),
            "username": f"user{i}",
            "ip": "192.168.1.70",
            "status": "FAILED"
        })

    result = detect_suspicious_ips(records)

    assert result == []


def test_successful_logins_are_not_flagged():

    records = []

    for i in range(10):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(seconds=i * 10),
            "username": f"user{i}",
            "ip": "192.168.1.80",
            "status": "SUCCESS"
        })

    result = detect_suspicious_ips(records)

    assert result == []


def test_password_spraying_five_different_users():

    records = []

    for i in range(5):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(seconds=i * 20),
            "username": f"user{i}",
            "ip": "192.168.1.90",
            "status": "FAILED"
        })

    result = detect_password_spraying(records)

    assert result == ["192.168.1.90"]


def test_password_spraying_same_username():

    records = []

    for i in range(5):
        records.append({
            "timestamp": datetime(2026, 12, 29, 10, 0, 0)
                        + timedelta(seconds=i * 20),
            "username": "alice",
            "ip": "192.168.1.100",
            "status": "FAILED"
        })

    result = detect_password_spraying(records)

    assert result == []

def test_invalid_ip_is_rejected():
    import ipaddress

    invalid_ip = "999.999.999.999"

    try:
        ipaddress.ip_address(invalid_ip)
        assert False, "Invalid IP should have been rejected"
    except ValueError:
        assert True


def test_invalid_timestamp_is_rejected():

    invalid_timestamp = "2026-13-45 10:00:00"

    try:
        datetime.strptime(
            invalid_timestamp,
            "%Y-%m-%d %H:%M:%S"
        )
        assert False, "Invalid timestamp should have been rejected"
    except ValueError:
        assert True