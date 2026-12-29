
import re

pattern = (
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"user=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)

records = []
malformed = 0

try:
    with open("sample_auth.log", "r") as file:

        for line in file:
            match = re.fullmatch(pattern, line.strip())

            if match:
                records.append(match.groupdict())
            else:
                malformed += 1

    successful = 0
    failed = 0

    for record in records:
        if record["status"] == "SUCCESS":
            successful += 1
        elif record["status"] == "FAILED":
            failed += 1

    print("\n--- Login Summary ---")
    print("Total valid records:", len(records))
    print("Successful logins:", successful)
    print("Failed logins:", failed)
    print("Malformed lines:", malformed)

except FileNotFoundError:
    print("Error: sample_auth.log was not found.")
    print("Please make sure the log file is in the project folder.")
