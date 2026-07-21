"""A tiny, deliberately insecure Flask app used as a demo/test target for webaudit.

Every check module in checks/ and offensive/path_probe.py has a matching
planted issue here:

- headers.py    -> no security headers set at all.
- cookies.py    -> session cookie missing Secure/HttpOnly/SameSite.
- forms.py      -> a login form whose action is an absolute http:// URL.
- exposure.py   -> a version string in the Server header, a generator meta
                   tag, and an HTML comment with a version number.
- path_probe.py -> a real, non-soft-404 response at /.env and /.git/HEAD.

Run only against localhost. Never deploy this app anywhere reachable.
"""

from __future__ import annotations

from flask import Flask, Response, make_response

app = Flask(__name__)

_INDEX_HTML = """<!doctype html>
<html>
<head>
  <meta name="generator" content="LegacyCMS 2.3.1">
  <title>Vulnerable demo app</title>
  <!-- build: acme-portal v1.4.2 (do not ship this comment) -->
</head>
<body>
  <h1>Demo login</h1>
  <form action="http://127.0.0.1:5000/login" method="post">
    <input type="text" name="username">
    <input type="password" name="password">
    <input type="submit" value="Log in">
  </form>
  <a href="/about">About</a>
</body>
</html>
"""

_ABOUT_HTML = "<!doctype html><html><body><p>Nothing to see here.</p></body></html>"


@app.after_request
def _add_leaky_headers(response: Response) -> Response:
    response.headers["Server"] = "Werkzeug/3.1.3 Python/3.13.5"
    response.headers["X-Powered-By"] = "LegacyCMS/2.3.1"
    return response


@app.route("/")
def index() -> Response:
    resp = make_response(_INDEX_HTML)
    resp.set_cookie("sessionid", "deadbeef1234", secure=False, httponly=False, samesite=None)
    return resp


@app.route("/about")
def about() -> str:
    return _ABOUT_HTML


@app.route("/login", methods=["POST"])
def login() -> str:
    return "not implemented in the demo app"


@app.route("/.env")
def dotenv() -> Response:
    body = "DATABASE_URL=postgres://demo:demo@localhost/demo\nSECRET_KEY=not-a-real-secret\n"
    resp = make_response(body)
    resp.headers["Content-Type"] = "text/plain"
    return resp


@app.route("/.git/HEAD")
def git_head() -> Response:
    resp = make_response("ref: refs/heads/main\n")
    resp.headers["Content-Type"] = "text/plain"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
