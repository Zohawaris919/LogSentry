
import re
import argparse
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Brute-force detection configuration
THRESHOLD = 5
WINDOW_MINUTES = 2

# Password spraying detection configuration
SPRAY_USERNAME_THRESHOLD = 5


def detect_suspicious_ips(records):
    """Detect IPs with repeated failed logins within the time window."""

    failed_times = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            failed_times[record["ip"]].append(record["timestamp"])

    suspicious_ips = []
    window = timedelta(minutes=WINDOW_MINUTES)

    for ip, timestamps in failed_times.items():

        timestamps.sort()
        left = 0

        for right in range(len(timestamps)):

            while timestamps[right] - timestamps[left] > window:
                left += 1

            attempts = right - left + 1

            if attempts >= THRESHOLD:
                suspicious_ips.append(ip)
                break

    return suspicious_ips


def detect_password_spraying(records):
    """Detect IPs failing logins against multiple usernames."""

    failed_attempts = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            failed_attempts[record["ip"]].append(
                (record["timestamp"], record["username"])
            )

    suspicious_ips = []
    window = timedelta(minutes=WINDOW_MINUTES)

    for ip, attempts in failed_attempts.items():

        attempts.sort(key=lambda item: item[0])

        left = 0
        username_counts = defaultdict(int)

        for right in range(len(attempts)):

            timestamp, username = attempts[right]
            username_counts[username] += 1

            while attempts[right][0] - attempts[left][0] > window:

                old_username = attempts[left][1]
                username_counts[old_username] -= 1

                if username_counts[old_username] == 0:
                    del username_counts[old_username]

                left += 1

            if len(username_counts) >= SPRAY_USERNAME_THRESHOLD:
                suspicious_ips.append(ip)
                break

    return suspicious_ips


def main():

    # Set up command-line argument parser
    parser = argparse.ArgumentParser(
        description="Analyse authentication log files."
    )

    parser.add_argument(
        "logfile",
        help="Path to the authentication log file"
    )

    args = parser.parse_args()

    # Regex pattern for extracting log information
    pattern = (
        r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
        r"user=(?P<username>\w+) "
        r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
        r"status=(?P<status>SUCCESS|FAILED)"
    )

    records = []
    malformed = 0

    try:

        # Read and parse authentication logs
        with open(args.logfile, "r", encoding="utf-8") as file:

            for line in file:

                match = re.fullmatch(pattern, line.strip())

                if not match:
                    malformed += 1
                    continue

                record = match.groupdict()

                # Validate IP address
                try:
                    ipaddress.ip_address(record["ip"])
                except ValueError:
                    malformed += 1
                    continue

                # Validate and convert timestamp
                try:
                    record["timestamp"] = datetime.strptime(
                        record["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )
                except ValueError:
                    malformed += 1
                    continue

                records.append(record)

        # Count successful and failed logins
        successful = 0
        failed = 0

        for record in records:
            if record["status"] == "SUCCESS":
                successful += 1
            elif record["status"] == "FAILED":
                failed += 1

        # Count failed logins per IP
        failed_ips = Counter()

        for record in records:
            if record["status"] == "FAILED":
                failed_ips[record["ip"]] += 1

        # Run both detection functions
        suspicious_ips = detect_suspicious_ips(records)
        spraying_ips = detect_password_spraying(records)

        # Display login summary
        print("\n--- Login Summary ---")
        print("Total valid records:", len(records))
        print("Successful logins:", successful)
        print("Failed logins:", failed)
        print("Malformed lines:", malformed)

        # Display top 5 IP addresses
        print("\n--- Failed Logins Per IP ---")

        for ip, count in failed_ips.most_common(5):
            print(f"{ip}: {count}")

        # Display brute-force detection
        print("\n--- Suspicious IP Detection ---")
        print("Detection threshold:", THRESHOLD)
        print("Time window:", WINDOW_MINUTES, "minutes")

        if suspicious_ips:
            for ip in suspicious_ips:
                print(
                    f"ALERT: {ip} generated "
                    f"{THRESHOLD} or more failed logins "
                    f"within {WINDOW_MINUTES} minutes."
                )
        else:
            print("No suspicious IP addresses detected.")

        # Display password spraying detection
        print("\n--- Password Spraying Detection ---")
        print("Username threshold:", SPRAY_USERNAME_THRESHOLD)
        print("Time window:", WINDOW_MINUTES, "minutes")

        if spraying_ips:
            for ip in spraying_ips:
                print(
                    f"ALERT: {ip} generated failed logins "
                    f"against {SPRAY_USERNAME_THRESHOLD} or more "
                    f"distinct usernames within {WINDOW_MINUTES} minutes."
                )
        else:
            print("No password spraying activity detected.")

    except FileNotFoundError:
        print(f"Error: File '{args.logfile}' was not found.")

    except (PermissionError, OSError) as error:
        print(f"Error reading file: {error}")


if __name__ == "__main__":
    main()
