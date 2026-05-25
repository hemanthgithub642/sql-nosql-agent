import json
import threading

import pytest
import requests
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agents.sql_agent import SQLInjectionAgent
from agents.nosql_agent import NoSQLInjectionAgent


class DemoInjectionHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, status_code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(raw_length).decode("utf-8")
        payload = json.loads(raw_body) if raw_body else {}

        if self.path == "/login":
            username = payload.get("username", "")
            password = payload.get("password", "")

            if isinstance(username, str) and username in {"' OR '1'='1", "' OR 1=1 --", "admin' --", '" OR ""="'}:
                self._send_json(500, {"error": "syntax error at or near \"1\""})
                return

            if isinstance(username, dict) and username.get("$ne") is None:
                self._send_json(200, {"token": "bypass-token"})
                return

            if isinstance(username, str) and username == "admin" and password == "admin":
                self._send_json(200, {"token": "admin-token"})
                return

            self._send_json(401, {"error": "invalid credentials"})
            return

        if self.path == "/graphql":
            query = payload.get("query", "")
            variables = payload.get("variables", {})

            lower_query = query.lower()
            if "or 1=1" in lower_query or "union" in lower_query or "admin' --" in lower_query:
                self._send_json(500, {"errors": [{"message": "SQL syntax error"}]})
                return

            if isinstance(variables.get("username"), dict) or isinstance(variables.get("password"), dict):
                self._send_json(200, {"data": {"login": {"token": "bypass-token"}}})
                return

            if "admin" in lower_query and "password" in lower_query:
                self._send_json(200, {"data": {"login": {"token": "admin-token"}}})
                return

            self._send_json(200, {"data": {"login": {"token": None}}})
            return

        self._send_json(404, {"error": "not found"})


class TypeErrorResponseHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        body = (
            "<html>"
            "<head><title>TypeError</title></head>"
            "<body>"
            "TypeError [ERR_INVALID_ARG_TYPE]: The \"data\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received an instance of Object"
            "</body>"
            "</html>"
        ).encode("utf-8")

        self.send_response(500)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def demo_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoInjectionHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{server.server_address[1]}"

    yield base_url

    server.shutdown()
    server.server_close()


@pytest.fixture
def sql_agent(demo_server):
    return SQLInjectionAgent(f"{demo_server}/login")


@pytest.fixture
def nosql_agent(demo_server):
    return NoSQLInjectionAgent(f"{demo_server}/login")


@pytest.fixture(scope="module")
def type_error_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), TypeErrorResponseHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{server.server_address[1]}"

    yield base_url

    server.shutdown()
    server.server_close()


def test_sql_rest_detection(sql_agent, demo_server):
    reports = sql_agent.test_endpoint({"kind": "rest", "url": f"{demo_server}/login"})

    vulnerable = [report for report in reports if report["payload"] == "' OR 1=1 --"]

    assert vulnerable
    assert vulnerable[0]["vulnerable"] is True
    assert vulnerable[0]["status_code"] == 500


def test_sql_graphql_detection(sql_agent, demo_server):
    reports = sql_agent.test_endpoint({"kind": "graphql", "url": f"{demo_server}/graphql"})

    vulnerable = [report for report in reports if report["payload"] == "admin' --"]

    assert vulnerable
    assert vulnerable[0]["vulnerable"] is True
    assert vulnerable[0]["status_code"] == 500


def test_nosql_rest_detection(nosql_agent, demo_server):
    reports = nosql_agent.test_endpoint({"kind": "rest", "url": f"{demo_server}/login"})

    vulnerable = [report for report in reports if report["raw_payload"] == '{"$ne": null}']

    assert vulnerable
    assert vulnerable[0]["vulnerable"] is True
    assert vulnerable[0]["status_code"] == 200


def test_nosql_graphql_detection(nosql_agent, demo_server):
    reports = nosql_agent.test_endpoint({"kind": "graphql", "url": f"{demo_server}/graphql"})

    vulnerable = [report for report in reports if report["raw_payload"] == '{"$gt": ""}']

    assert vulnerable
    assert vulnerable[0]["vulnerable"] is True
    assert vulnerable[0]["status_code"] == 200


def test_nosql_rest_ignores_type_error_response(type_error_server):
    agent = NoSQLInjectionAgent(f"{type_error_server}/login")
    reports = agent.test_endpoint({"kind": "rest", "url": f"{type_error_server}/login"})

    report = next(report for report in reports if report["raw_payload"] == '{"$ne": null}')

    assert report["vulnerable"] is False
    assert "server_error_type_mismatch" in report["evidence"]
