# LogSentry 🔐

**A beginner-friendly Python authentication log analyser.**

LogSentry is a cybersecurity learning project that reads authentication logs, extracts important information, and summarises successful and failed login attempts.

## Project Objectives

- Read authentication logs line by line.
- Extract timestamps, usernames, IP addresses, and login statuses using regular expressions.
- Store extracted records in Python dictionaries and lists.
- Count successful and failed login attempts.
- Detect and skip malformed log entries without crashing.

## Project Files

| File | Description |
|---|---|
| `generate_sample.py` | Generates fictional authentication log records. |
| `sample_auth.log` | Contains generated sample authentication records. |
| `logsentry.py` | Parses logs and displays a login summary. |

## Technologies Used

- Python 3
- Regular Expressions (`re`)
- File Handling
- Git and GitHub

## Example Output

```text
--- Login Summary ---
Total valid records: 60
Successful logins: 22
Failed logins: 38
Malformed lines: 3
```

*Your login counts may differ because the sample generator selects statuses randomly.*

## How to Run

1. Make sure Python 3 is installed.
2. Clone this repository.
3. Open the project folder in your terminal.
4. Generate sample logs:

```bash
python generate_sample.py
```

5. Run the analyser:

```bash
python logsentry.py
```

## Ethical and Legal Notice

This project uses fictional, generated sample authentication logs only.

Only analyse systems and logs that you own or have explicit permission to access. Unauthorised access, monitoring, or testing of computer systems may be illegal and unethical.

## Project Status

**Week 1: Authentication Log Parsing — Completed**

This project is part of my cybersecurity learning journey, focused on developing practical Python and security log-analysis skills.
## Internship

This project was built during the remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). Each weekly milestone was reviewed and approved by the SkillMe team.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=4360)

Verified Proof of Work: https://www.skill-me-intern.in/portfolio.html?student_id=4360
