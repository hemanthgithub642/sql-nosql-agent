import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agents.nosql_agent import NoSQLInjectionAgent
from agents.sql_agent import SQLInjectionAgent


class DemoInjectionHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, status_code, body):
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self):
        raw_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(raw_length).decode("utf-8")
        payload = json.loads(raw_body) if raw_body else {}

        if self.path == "/login":
            username = payload.get("username")
            password = payload.get("password")

            if isinstance(username, str) and username in {
                "' OR '1'='1",
                "' OR 1=1 --",
                "admin' --",
                '" OR ""="',
            }:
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

            self._send_json(200, {"data": {"login": {"token": None}}})
            return

        self._send_json(404, {"error": "not found"})


def start_demo_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoInjectionHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    return server, base_url


def load_target_file(path, default_kind):
    path = Path(path)
    if not path.exists():
        return []

    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []

    if not isinstance(loaded, list):
        return []

    targets = []
    for item in loaded:
        if isinstance(item, str):
            targets.append({"kind": default_kind, "url": item})
            continue
        if not isinstance(item, dict):
            continue
        kind = item.get("kind", default_kind)
        url = item.get("url")
        if url:
            targets.append({"kind": kind, "url": url})

    return targets


def rewrite_demo_targets(targets, base_url):
    demo_targets = {
        "http://127.0.0.1:8765/login": f"{base_url}/login",
        "http://127.0.0.1:8765/graphql": f"{base_url}/graphql",
    }

    for target in targets:
        if target["url"] in demo_targets:
            target["url"] = demo_targets[target["url"]]


def summarize(results):
    vulnerable = sum(1 for result in results if result["vulnerable"])
    safe = sum(1 for result in results if not result["vulnerable"] and result["status_code"] is not None)
    errors = sum(1 for result in results if result["status_code"] is None)
    return vulnerable, safe, errors


def write_report(report_path, sql_results, nosql_results):
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "sql": sql_results,
        "nosql": nosql_results,
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def main():
    rest_targets = load_target_file("targets/rest_targets.json", "rest")
    graphql_targets = load_target_file("targets/graphql_targets.json", "graphql")

    server = None
    use_demo = not rest_targets or not graphql_targets

    if use_demo:
        server, base_url = start_demo_server()
        if not rest_targets:
            rest_targets = [{"kind": "rest", "url": f"{base_url}/login"}]
        if not graphql_targets:
            graphql_targets = [{"kind": "graphql", "url": f"{base_url}/graphql"}]
    elif any(target["url"] == "http://127.0.0.1:8765/login" for target in rest_targets) or any(
        target["url"] == "http://127.0.0.1:8765/graphql" for target in graphql_targets
    ):
        server, base_url = start_demo_server()
        rewrite_demo_targets(rest_targets, base_url)
        rewrite_demo_targets(graphql_targets, base_url)

    try:
        sql_agent = SQLInjectionAgent(rest_targets[0]["url"])
        nosql_agent = NoSQLInjectionAgent(rest_targets[0]["url"])

        sql_results = []
        nosql_results = []

        for target in rest_targets:
            sql_results.extend(sql_agent.test_endpoint(target))
            nosql_results.extend(nosql_agent.test_endpoint(target))

        for target in graphql_targets:
            sql_results.extend(sql_agent.test_endpoint(target))
            nosql_results.extend(nosql_agent.test_endpoint(target))

        sql_vulnerable, sql_safe, sql_errors = summarize(sql_results)
        nosql_vulnerable, nosql_safe, nosql_errors = summarize(nosql_results)

        write_report(Path("reports/latest_injection_report.json"), sql_results, nosql_results)

        print("\n=== SQL Injection Testing ===")
        for result in sql_results:
            if result["status_code"] is None:
                status = "ERROR"
            elif result["vulnerable"]:
                status = "VULNERABLE"
            else:
                status = "SAFE"
            print(f"[{status}] {result['kind']} payload={result['payload']} status={result['status_code']}")

        print("\n=== NoSQL Injection Testing ===")
        for result in nosql_results:
            if result["status_code"] is None:
                status = "ERROR"
            elif result["vulnerable"]:
                status = "VULNERABLE"
            else:
                status = "SAFE"
            print(f"[{status}] {result['kind']} payload={result['raw_payload']} status={result['status_code']}")

        print("\n=== Summary ===")
        print(f"SQL vulnerable: {sql_vulnerable}, safe: {sql_safe}, errors: {sql_errors}")
        print(f"NoSQL vulnerable: {nosql_vulnerable}, safe: {nosql_safe}, errors: {nosql_errors}")
        print("Report saved to reports/latest_injection_report.json")
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()