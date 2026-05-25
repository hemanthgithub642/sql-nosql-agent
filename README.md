# SQL / NoSQL Injection Demo Project

## Overview
This project demonstrates a simple agentic workflow for testing SQL Injection and NoSQL Injection against:

- REST endpoints
- GraphQL endpoints

It includes:

- A SQL injection agent
- A NoSQL injection agent
- A small demo server for local execution
- A report generator
- Automated tests for the core scenarios

## Repository structure

- `main.py` – entrypoint for running the demo flow
- `agents/sql_agent.py` – SQL injection detection agent
- `agents/nosql_agent.py` – NoSQL injection detection agent
- `payloads/sql_payloads.txt` – SQL payload list
- `payloads/nosql_payloads.txt` – NoSQL payload list
- `targets/rest_targets.json` – REST target configuration
- `targets/graphql_targets.json` – GraphQL target configuration
- `reports/latest_injection_report.json` – latest raw scan report
- `tests/test_injection_agents.py` – automated validation tests

## How to run

### 1. Install dependencies

```powershell
pip install -r requirements.txt
```

### 2. Run the full scan

```powershell
$env:PYTHONPATH = "$PWD"
python main.py
```

### 3. Run tests

```powershell
$env:PYTHONPATH = "$PWD"
pytest tests/test_injection_agents.py
```

## Target configuration

The project uses two JSON files to define targets:

- `targets/rest_targets.json`
- `targets/graphql_targets.json`

If both files are empty, the application falls back to a local demo server and runs the built-in demonstration flow.

To target real APIs, replace the arrays with endpoint objects like:

```json
[
  {
    "name": "owasp-juice-shop-rest",
    "kind": "rest",
    "url": "https://demo.owasp-juice.shop/rest/user/login"
  }
]
```

```json
[
  {
    "name": "trevorblades-graphql",
    "kind": "graphql",
    "url": "https://countries.trevorblades.com/"
  }
]
```

## Output reports

The raw report is written to:

- `reports/latest_injection_report.json`

A human-readable summary is also available here:

- `reports/latest_injection_report_summary.md`

## Current target behavior

The current repository configuration is pointing to live targets in `targets/rest_targets.json` and `targets/graphql_targets.json`.

If both target files are empty, the application falls back to the built-in local demo server automatically.

## Notes for managers

This project is intended to show:

- SQL Injection detection for REST and GraphQL flows
- NoSQL Injection detection for REST and GraphQL flows
- A repeatable, test-backed workflow for security validation
- A clear report artifact suitable for review and sharing
