import json
from pathlib import Path

import requests


class SQLInjectionAgent:
    SQL_INDICATORS = (
        "sql",
        "syntax",
        "union",
        "mysql",
        "sqlite",
        "database",
        "unexpected token",
        "near",
    )

    def __init__(self, url, client=None):
        self.url = url
        self.client = client or requests

    def load_payloads(self):
        payload_path = Path(__file__).resolve().parents[1] / "payloads" / "sql_payloads.txt"
        with payload_path.open("r", encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]

    def _normalize_target(self, endpoint=None):
        if endpoint is None:
            return {"kind": "rest", "url": self.url}
        if isinstance(endpoint, str):
            return {"kind": "rest", "url": endpoint}
        if "url" not in endpoint:
            endpoint = {**endpoint, "url": self.url}
        return endpoint

    def _decode_response(self, response):
        try:
            return response.json()
        except ValueError:
            return response.text

    def _extract_error_text(self, body):
        if isinstance(body, dict):
            if "errors" in body and isinstance(body["errors"], list):
                messages = []
                for error in body["errors"]:
                    if isinstance(error, dict) and "message" in error:
                        messages.append(str(error["message"]))
                if messages:
                    return " ".join(messages)
            if "error" in body:
                return str(body["error"])
            if "message" in body:
                return str(body["message"])
        return str(body)

    def _contains_sql_indicators(self, text):
        lowered = str(text).lower()
        return any(indicator in lowered for indicator in self.SQL_INDICATORS)

    def _build_graphql_query(self, payload):
        escaped_payload = payload.replace("\\", "\\\\").replace('"', '\\"')
        return {
            "query": (
                'query Login { '
                f'login(username: "{escaped_payload}", password: "{escaped_payload}") '
                '{ token } '
                '}'
            )
        }

    def _request_payload(self, endpoint, payload):
        kind = endpoint.get("kind", "rest")
        url = endpoint.get("url", self.url)

        try:
            if kind == "graphql":
                request_body = self._build_graphql_query(payload)
            else:
                request_body = {"username": payload, "password": payload}

            response = self.client.post(url, json=request_body, timeout=10)
            return response.status_code, self._decode_response(response)
        except Exception as exc:
            return None, {"error": str(exc)}

    def _classify(self, status_code, body, endpoint):
        evidence = []
        body_text = self._extract_error_text(body)

        if status_code is None:
            evidence.append(f"request_error={body_text}")
            return False, evidence

        if status_code >= 500:
            evidence.append(f"status_code={status_code}")
            if body_text:
                evidence.append(f"body={body_text}")
            return True, evidence

        if endpoint.get("kind") == "graphql" and isinstance(body, dict):
            if "errors" in body and body["errors"]:
                error_text = self._extract_error_text(body)
                if self._contains_sql_indicators(error_text):
                    evidence.append("graphql_errors=sql_related")
                    evidence.append(f"body={error_text}")
                    return True, evidence

        if self._contains_sql_indicators(body_text):
            evidence.append("response_contains_sql_indicator")
            evidence.append(f"body={body_text}")
            return True, evidence

        return False, evidence

    def test_endpoint(self, endpoint=None):
        target = self._normalize_target(endpoint)
        reports = []

        for payload in self.load_payloads():
            status_code, body = self._request_payload(target, payload)
            vulnerable, evidence = self._classify(status_code, body, target)
            reports.append(
                {
                    "agent": "sql",
                    "kind": target.get("kind", "rest"),
                    "url": target.get("url", self.url),
                    "payload": payload,
                    "status_code": status_code,
                    "body": body,
                    "vulnerable": vulnerable,
                    "evidence": evidence,
                }
            )

        return reports