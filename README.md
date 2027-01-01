
# LogSentry – Authentication Log Analyzer

## 1. Project Overview

LogSentry is a Python cybersecurity project that analyzes authentication logs to identify suspicious login activity.

The project began as a basic login log parser and was extended with defensive detection capabilities.

It can:

- Extract authentication information from log files.
- Count successful and failed login attempts.
- Identify the IP addresses generating the most failed logins.
- Detect repeated failed login attempts (brute-force patterns).
- Detect failed login attempts against multiple usernames (password-spraying patterns).
- Validate IP addresses and timestamps.
- Handle malformed log records without crashing.

The project uses artificially generated log data. It does not attack, scan, or access real systems.

---

## 2. Project Structure

| File | Purpose |
|---|---|
| `generate_sample.py` | Generates artificial authentication logs. |
| `sample_auth.log` | Contains generated login records. |
| `logsentry.py` | Parses logs, validates records, and detects suspicious activity. |
| `test_logsentry.py` | Tests the detection functions using pytest. |
| `README.md` | Project documentation and learning notes. |

---

## 3. How the Project Works

The overall workflow:

1. Generate sample authentication logs.
2. Read the log file line by line.
3. Extract information using regular expressions.
4. Validate the extracted IP address.
5. Convert and validate the timestamp.
6. Skip malformed or invalid records.
7. Store valid records in a list of dictionaries.
8. Count successful and failed login attempts.
9. Group failed attempts by IP address.
10. Detect brute-force and password-spraying patterns.
11. Display the analysis results.

Only records that pass validation are included in the detection process.

---

## 4. Python Concepts and Techniques

### A. Regular Expressions (Regex)

Regex extracts structured information from each log line.

The parser extracts four fields:

- `timestamp`: When the login attempt happened.
- `username`: Which account was targeted.
- `ip`: The source IP address.
- `status`: Whether the attempt was SUCCESS or FAILED.

Named groups make extracted values easier to access.

### B. IP Address Validation

The `ipaddress` module validates extracted IP addresses.

Example:

```python
ipaddress.ip_address(record["ip"])
```

Why is this important?

The regular expression checks the IP address format, but it cannot guarantee that the address is valid.

For example:

- `192.168.1.50` → Valid.
- `999.999.999.999` → Invalid.

Invalid IP addresses are counted as malformed records and skipped.

### C. Datetime Conversion and Validation

Timestamps are converted from strings into Python datetime objects.

Example:

```python
record["timestamp"] = datetime.strptime(
    record["timestamp"],
    "%Y-%m-%d %H:%M:%S"
)
```

Why?

Datetime objects allow us to calculate the difference between login attempts.

Invalid dates, such as `2026-13-45 10:00:00`, raise a `ValueError`. The program catches this error, counts the record as malformed, and continues processing.

### D. Dictionaries and Lists

Each valid log record is stored as a dictionary.

Example:

```python
{
    "timestamp": datetime(2026, 12, 29, 10, 0, 0),
    "username": "alice",
    "ip": "192.168.1.50",
    "status": "FAILED"
}
```

All valid records are stored in a list.

### E. Counter and defaultdict

- `Counter` counts failed login attempts per IP.
- `defaultdict(list)` groups timestamps and login information by IP.
- `defaultdict(int)` tracks the number of attempts for each username inside a time window.

### F. Argparse

The `argparse` module allows the user to provide a log file path through the command line.

Example:

```powershell
python logsentry.py sample_auth.log
```

This makes the script reusable with different log files.

### G. Exception Handling

The project uses exception handling to prevent common errors from crashing the program.

Examples:

- `FileNotFoundError`: Handles a missing log file.
- `PermissionError`: Handles insufficient file permissions.
- `OSError`: Handles other file-reading problems.
- `ValueError`: Handles invalid IP addresses and timestamps.

---

## 5. Detection Logic

### A. Brute-Force Detection

Brute-force attacks involve repeated attempts to access an account by guessing credentials.

Our detection rule:

1. Group failed login attempts by IP address.
2. Sort their timestamps.
3. Examine attempts within a two-minute sliding window.
4. Flag an IP if it makes five or more failed attempts within that window.

Configuration:

```python
THRESHOLD = 5
WINDOW_MINUTES = 2
```

Important distinction:

The total number of failed logins is not the same as the number of failed logins within two minutes.

Examples:

- Five failures within two minutes → Flag the IP.
- Five failures spread over one hour → Do not flag the IP.

The sliding window checks the timing of attempts rather than simply counting all failures.

### B. Password-Spraying Detection

Password spraying involves trying one or a small set of passwords against multiple accounts.

Our logs do not contain password information. Therefore, this detector identifies a suspicious multi-account failure pattern rather than proving that the same password was used.

Our detection rule:

1. Group failed login attempts by IP.
2. Track the usernames targeted by each IP.
3. Use a two-minute sliding window.
4. Flag an IP if it targets five or more distinct usernames within that window.

Configuration:

```python
SPRAY_USERNAME_THRESHOLD = 5
```

Examples:

- Five different usernames targeted within two minutes → Flag the IP.
- Five attempts against the same username → Do not flag it as password spraying.

---

## 6. Sliding Window Algorithm

The sliding window checks whether events occur within a specific time period.

It uses two pointers:

- `left`: Marks the beginning of the current time window.
- `right`: Marks the newest attempt being examined.

The process:

1. Sort timestamps chronologically.
2. Move the `right` pointer through the attempts.
3. Calculate the time difference between the newest and oldest attempts.
4. If the difference exceeds two minutes, move `left` forward.
5. Count the attempts remaining inside the window.
6. Flag the IP when the configured threshold is reached.

For password spraying, the algorithm also maintains username counts so that repeated attempts against one username do not count as multiple distinct usernames.

The window includes attempts exactly two minutes apart.

---

## 7. Automated Testing with Pytest

Pytest is used to verify that the detection functions behave as expected.

The tests use small, manually created records rather than relying on randomly generated logs.

### Current Test Cases

| Test | Expected behavior |
|---|---|
| Five failures within two minutes | Brute-force alert |
| Five failures spread over one hour | No brute-force alert |
| Four failures within two minutes | No brute-force alert |
| Ten successful logins | No brute-force alert |
| Five different usernames within two minutes | Password-spraying alert |
| Five attempts against the same username | No password-spraying alert |

Run all tests:

```powershell
python -m pytest -v
```

The six current detection tests passed during project verification.

Additional validation tests can be added for invalid IP addresses, invalid timestamps, and malformed log records.

---

## 8. How to Run the Project

### Step 1: Generate sample logs

```powershell
python generate_sample.py
```

### Step 2: Analyze the logs

```powershell
python logsentry.py sample_auth.log
```

### Step 3: Run automated tests

```powershell
python -m pytest -v
```

### Step 4: Analyze another log file

```powershell
python logsentry.py another_log.log
```

The script accepts a file path as a command-line argument.

---

## 9. Example Analysis Results

A successful run with the current sample log produced:

```text
--- Login Summary ---
Total valid records: 65
Successful logins: 40
Failed logins: 25
Malformed lines: 3

--- Suspicious IP Detection ---
Detection threshold: 5
Time window: 2 minutes
ALERT: 192.168.1.50 generated 5 or more failed logins within 2 minutes.

--- Password Spraying Detection ---
Username threshold: 5
Time window: 2 minutes
ALERT: 192.168.1.50 generated failed logins against 5 or more distinct usernames within 2 minutes.
```

Note: The sample generator includes five deliberately created failed login attempts from `192.168.1.50`, targeting five different usernames within two minutes.

---

## 10. Skills Demonstrated

Through this project, I practiced:

- Python programming.
- File handling and log analysis.
- Regular expressions.
- IP address validation.
- Datetime manipulation and validation.
- Dictionaries, lists, Counter and defaultdict.
- Exception handling.
- Command-line argument parsing with argparse.
- Brute-force detection logic.
- Password-spraying pattern detection.
- Sliding window algorithms.
- Automated testing with pytest.
- Git and GitHub version control.

---

## 11. Project Learning Notes

Key concepts to remember:

1. A log parser extracts information; a detection engine applies rules to identify suspicious behavior.
2. A failed login count alone does not prove an attack.
3. Time-based detection requires datetime objects.
4. A sliding window checks activity within a specific time interval.
5. Brute-force detection focuses on repeated failures.
6. Password-spraying detection focuses on failures against multiple distinct usernames.
7. IP validation checks whether an extracted IP address is actually valid.
8. Exception handling allows malformed records to be skipped without crashing the program.
9. Automated tests verify both positive and negative detection scenarios.
10. Detection thresholds are configurable so the rules can be adjusted.

---

## 12. Future Improvements

Possible improvements:

- Export alerts to a CSV report.
- Add severity levels to suspicious IP addresses.
- Detect successful logins after repeated failures.
- Add tests for invalid IP addresses and timestamps.
- Separate log parsing into a reusable function.
- Support larger log files efficiently.
- Create a simple dashboard for viewing alerts.

---

## 13. Ethical Use

This project uses only artificially generated authentication logs, fake usernames, and private IP addresses.

It is intended for educational and defensive cybersecurity purposes.

Never scan, attack, or access systems without explicit authorization.

---

**Project:** LogSentry – Authentication Log Analyzer  
**Language:** Python  
**Testing Framework:** Pytest  
**Purpose:** Educational cybersecurity log analysis
