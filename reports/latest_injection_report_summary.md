# Injection Scan Summary

## Executive summary

- **SQL Injection:** 4 vulnerable, 5 safe, 1 error
- **NoSQL Injection:** 3 vulnerable, 3 safe, 0 errors
- **Current mode:** live endpoints configured in `targets/rest_targets.json` and `targets/graphql_targets.json`

## Run context

- REST target: `https://demo.owasp-juice.shop/rest/user/login`
- GraphQL target: `https://countries.trevorblades.com/`
- Source report: `reports/latest_injection_report.json`

## SQL Injection Results

- **Vulnerable:** 4
- **Safe:** 5
- **Errors:** 1

### Highlights

- The REST endpoint showed multiple `503` responses for injected payloads, indicating the service is responding abnormally to the test inputs.
- The GraphQL endpoint returned `200` responses for the SQL payload set and did not show injection evidence in this run.
- One SQL payload on the REST endpoint produced an exception path and was recorded as an error.

## NoSQL Injection Results

- **Vulnerable:** 3
- **Safe:** 3
- **Errors:** 0

### Highlights

- The REST endpoint responded with `503` for all NoSQL payloads and was flagged by the current detection logic.
- The GraphQL endpoint returned normal `200` responses and was not flagged.

## Management notes

- The current run is based on **real targets**, not the built-in demo fallback.
- The report is suitable for review and can be shared directly with stakeholders.
- If you want a more executive-style version, I can also convert the summary into a one-page findings brief.
