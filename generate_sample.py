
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

    for i in range(60):

        timestamp = start_time + timedelta(minutes=i)
        username = random.choice(users)
        ip = random.choice(ips)
        status = random.choice(["SUCCESS", "FAILED"])

        log_line = (
            f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
            f"user={username} ip={ip} status={status}\n"
        )

        file.write(log_line)

print("60 sample login records generated successfully!")
