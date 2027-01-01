
import random
from datetime import datetime, timedelta

# Fictional usernames
users = ["alice", "bob", "charlie", "david", "emma"]

# Fictional private IP addresses
ips = [
    "192.168.1.10",
    "192.168.1.15",
    "192.168.1.20",
    "192.168.1.25",
    "192.168.1.30"
]

# Generate 60 sample login records
with open("sample_auth.log", "w") as file:

    start_time = datetime(2026, 12, 29, 9, 0, 0)

    # Activity A: Ordinary login activity
    for i in range(60):

        timestamp = start_time + timedelta(minutes=i)
        username = random.choice(users)
        ip = random.choice(ips)
        status = "FAILED" if i % 3 == 0 else "SUCCESS"

        log_line = (
            f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
            f"user={username} ip={ip} status={status}\n"
        )

        file.write(log_line)

    # Activity B: Suspicious repeated failed logins
    suspicious_ip = "192.168.1.50"
    suspicious_users = ["alice", "bob", "charlie", "david", "emma"]
    suspicious_start = datetime(2026, 12, 29, 10, 0, 0)

    for i in range(5):

        timestamp = suspicious_start + timedelta(seconds=i * 30)
        username = suspicious_users[i]
        status = "FAILED"

        log_line = (
            f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
            f"user={username} ip={suspicious_ip} status={status}\n"
        )

        file.write(log_line)

    # Add malformed entries for testing
    file.write("INVALID LOG ENTRY\n")
    file.write("2026-12-29 user=bob\n")
    file.write("This is not a valid authentication record\n")

print("Sample login records generated successfully!")