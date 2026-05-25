import json
from pathlib import Path

import requests


class NoSQLInjectionAgent:
    def __init__(self, url, client=None):
        self.url = url
        self.client = client or requests

    def load_payloads(self):
        payload_path = Path(__file__).resolve().parents[1] / "payloads" / "nosql_payloads.txt"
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

    def _extract_token(self, body):
        if isinstance(body, dict):
            if isinstance(body.get("data"), dict):
                login = body["data"].get("login")
                if isinstance(login, dict):
                    return login.get("token")
            if "token" in body:
                return body.get("token")
            if body.get("authenticated") is True:
                return True
        return None

    def _path_exists(self, body, path):
        current = body
        for part in path:
            if not isinstance(current, dict) or part not in current:
                return False
            current = current[part]
        return True

    def _is_type_error_response(self, body):
        text = str(body).lower()
        markers = (
            "err_invalid_arg_type",
            "must be of type string",
            "received an instance of object",
            "typeerror",
            "hash.update",
        )
        return any(marker in text for marker in markers)

    def _is_vulnerable(self, status_code, body, endpoint):
        if status_code is None:
            return False, [f"request_error={body.get('error', 'unknown_error')}"]

        if status_code >= 500:
            if self._is_type_error_response(body):
                return False, [f"status_code={status_code}", "server_error_type_mismatch"]
            return True, [f"status_code={status_code}"]

        token = self._extract_token(body)
        if token not in (None, False):
            return True, ["response_returned_authentication_token"]

        if endpoint.get("kind") == "graphql" and isinstance(body, dict):
            if self._path_exists(body, ["data", "login", "token"]):
                return body["data"]["login"]["token"] is not None, ["graphql_login_token_present"]

        if isinstance(body, dict):
            if body.get("authenticated") is True:
                return True, ["authenticated_flag_set"]

        return False, []

    def _build_graphql_request(self, payload_obj):
        return {
            "query": (
                "query Login($username: JSON!, $password: JSON!) { "
                "login(username: $username, password: $password) { token } "
                "}"
            ),
            "variables": {
                "username": payload_obj,
                "password": payload_obj,
            },
        }

    def _request_payload(self, endpoint, raw_payload):
        try:
            payload_obj = json.loads(raw_payload)
            kind = endpoint.get("kind", "rest")
            url = endpoint.get("url", self.url)

            if kind == "graphql":
                request_body = self._build_graphql_request(payload_obj)
            else:
                request_body = {"username": payload_obj, "password": payload_obj}

            response = self.client.post(url, json=request_body, timeout=10)
            return response.status_code, self._decode_response(response)
        except Exception as exc:
            return None, {"error": str(exc)}

    def test_endpoint(self, endpoint=None):
        target = self._normalize_target(endpoint)
        reports = []

        for raw_payload in self.load_payloads():
            status_code, body = self._request_payload(target, raw_payload)
            vulnerable, evidence = self._is_vulnerable(status_code, body, target)
            reports.append(
                {
                    "agent": "nosql",
                    "kind": target.get("kind", "rest"),
                    "url": target.get("url", self.url),
                    "raw_payload": raw_payload,
                    "status_code": status_code,
                    "body": body,
                    "vulnerable": vulnerable,
                    "evidence": evidence,
                }
            )

        return reports