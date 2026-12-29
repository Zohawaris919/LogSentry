
import re
import argparse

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

# Create list and counters
records = []
malformed = 0

try:
    # Open the file supplied through the terminal
    with open(args.logfile, "r") as file:

        for line in file:
            match = re.fullmatch(pattern, line.strip())

            if match:
                records.append(match.groupdict())
            else:
                malformed += 1

    # Count successful and failed logins
    successful = 0
    failed = 0

    for record in records:
        if record["status"] == "SUCCESS":
            successful += 1
        elif record["status"] == "FAILED":
            failed += 1

    # Display summary
    print("\n--- Login Summary ---")
    print("Total valid records:", len(records))
    print("Successful logins:", successful)
    print("Failed logins:", failed)
    print("Malformed lines:", malformed)

except FileNotFoundError:
    print(f"Error: File '{args.logfile}' was not found.")
