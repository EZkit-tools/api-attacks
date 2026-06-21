#!/usr/bin/env python3
"""
Vulnerable API Test Server
For testing api_bypass.py modules.

Features:
  - GraphQL endpoint with introspection, broken auth mutations
  - JS files with hardcoded API keys and secrets
  - User profile endpoints vulnerable to IDOR and BFLA
  - Registration/profile update with mass assignment vulns
  - JWT auth (HS256 with weak secret 'apisecret123')

Run:  python3 vuln_api_server.py [--port 5000]
"""

import json
import sys
import re
import hmac
import hashlib
import base64
import time
import argparse
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, urlencode

JWT_SECRET = "apisecret123"

# ── Fake user database ──
USERS = {
    "1": {"id": 1, "username": "alice", "email": "alice@example.com", "role": "user",
           "is_admin": False, "balance": 100, "plan": "free", "verified": True},
    "2": {"id": 2, "username": "bob", "email": "bob@example.com", "role": "user",
           "is_admin": False, "balance": 250, "plan": "basic", "verified": True},
    "3": {"id": 3, "username": "charlie", "email": "charlie@example.com", "role": "admin",
           "is_admin": True, "balance": 999999, "plan": "enterprise", "verified": True},
    "4": {"id": 4, "username": "diana", "email": "diana@example.com", "role": "user",
           "is_admin": False, "balance": 50, "plan": "free", "verified": False},
}

# Registered users beyond the seed data (mass assignment targets)
REGISTERED_USERS = {}
REG_COUNTER = 100


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s):
    s = s.replace("-", "+").replace("_", "/")
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.b64decode(s)


def make_jwt(payload_data):
    header = {"alg": "HS256", "typ": "JWT"}
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload_data, separators=(",", ":")).encode())
    msg = f"{h}.{p}"
    sig = hmac.new(JWT_SECRET.encode(), msg.encode(), hashlib.sha256).digest()
    return f"{msg}.{b64url_encode(sig)}"


def verify_jwt(token):
    """Verify JWT and return payload or None."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        h = b64url_decode(parts[0])
        header = json.loads(h)
        p = b64url_decode(parts[1])
        payload = json.loads(p)
        msg = f"{parts[0]}.{parts[1]}"
        expected_sig = hmac.new(JWT_SECRET.encode(), msg.encode(), hashlib.sha256).digest()
        actual_sig = b64url_decode(parts[2])
        if hmac.compare_digest(expected_sig, actual_sig):
            return payload
        return None
    except Exception:
        return None


# Pre-generate some JWTs for testing
ALICE_TOKEN = make_jwt({"sub": "1", "username": "alice", "role": "user", "iat": int(time.time())})
ADMIN_TOKEN = make_jwt({"sub": "3", "username": "charlie", "role": "admin", "iat": int(time.time())})


# ── GraphQL Schema Definition ──
GRAPHQL_SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": {"name": "Subscription"},
    "types": [
        {
            "kind": "OBJECT", "name": "Query", "description": "Root query type",
            "fields": [
                {
                    "name": "user", "description": "Get user by ID",
                    "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID", "ofType": None}, "defaultValue": None}],
                    "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "users", "description": "List all users",
                    "args": [],
                    "type": {"kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": "User", "ofType": None}},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "secretNotes", "description": "Get secret notes (admin only)",
                    "args": [],
                    "type": {"kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": "Note", "ofType": None}},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "debugInfo", "description": "Debug information",
                    "args": [],
                    "type": {"kind": "OBJECT", "name": "DebugInfo", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        {
            "kind": "OBJECT", "name": "Mutation", "description": "Root mutation type",
            "fields": [
                {
                    "name": "createUser", "description": "Create a new user",
                    "args": [
                        {"name": "username", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, "defaultValue": None},
                        {"name": "email", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, "defaultValue": None},
                    ],
                    "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "deleteUser", "description": "Delete a user (admin only)",
                    "args": [
                        {"name": "id", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}, "defaultValue": None},
                    ],
                    "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "updateRole", "description": "Update user role (admin only)",
                    "args": [
                        {"name": "id", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}, "defaultValue": None},
                        {"name": "role", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, "defaultValue": None},
                    ],
                    "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
                {
                    "name": "resetPassword", "description": "Reset user password",
                    "args": [
                        {"name": "email", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, "defaultValue": None},
                    ],
                    "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        {
            "kind": "OBJECT", "name": "Subscription", "description": "Root subscription type",
            "fields": [
                {
                    "name": "userCreated", "description": "New user events",
                    "args": [],
                    "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    "isDeprecated": False, "deprecationReason": None
                },
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        {
            "kind": "OBJECT", "name": "User", "description": "User type",
            "fields": [
                {"name": "id", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "ID", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "username", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "email", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "role", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "balance", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "Float", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "plan", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        {
            "kind": "OBJECT", "name": "Note", "description": "Secret note",
            "fields": [
                {"name": "id", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "ID", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "content", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "author", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        {
            "kind": "OBJECT", "name": "DebugInfo", "description": "Debug information",
            "fields": [
                {"name": "version", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "environment", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
                {"name": "database", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}, "isDeprecated": False, "deprecationReason": None},
            ],
            "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None
        },
        # Scalar types
        {"kind": "SCALAR", "name": "String", "description": "String scalar", "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "ID", "description": "ID scalar", "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "Boolean", "description": "Boolean scalar", "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "Float", "description": "Float scalar", "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "Int", "description": "Int scalar", "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None},
        # Introspection types
        {"kind": "OBJECT", "name": "__Schema", "description": "Introspection schema", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "__Type", "description": "Introspection type", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "__Field", "description": "Introspection field", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "__InputValue", "description": "Introspection input value", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "__EnumValue", "description": "Introspection enum value", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "__Directive", "description": "Introspection directive", "fields": [], "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None},
    ],
    "directives": [
        {"name": "skip", "description": "Skip field", "locations": ["FIELD"], "args": []},
        {"name": "include", "description": "Include field", "locations": ["FIELD"], "args": []},
    ]
}

# Known field names for suggestion exploitation
KNOWN_FIELDS = ["user", "users", "secretNotes", "debugInfo", "admin", "secret", "password",
                "token", "delete", "create", "internal", "debug", "hidden", "config"]


def graphql_field_suggestions(field_name):
    """Return field name suggestions for misspelled queries."""
    suggestions = []
    for known in KNOWN_FIELDS:
        # Simple prefix matching for suggestions
        if field_name[:3] == known[:3] or field_name[:4] == known[:4]:
            suggestions.append(known)
    return suggestions


def execute_graphql(query_text, variables=None):
    """Minimal GraphQL executor."""
    query_text = query_text.strip()

    # Introspection: __schema
    if "__schema" in query_text:
        return {"data": {"__schema": GRAPHQL_SCHEMA}}

    # Introspection: __type
    type_match = re.search(r'__type\s*\(\s*name\s*:\s*"([^"]+)"\s*\)', query_text)
    if type_match:
        type_name = type_match.group(1)
        for t in GRAPHQL_SCHEMA["types"]:
            if t["name"] == type_name:
                return {"data": {"__type": t}}
        return {"data": {"__type": None}}

    # __typename
    if query_text.strip("{}() \n") == "__typename":
        return {"data": {"__typename": "Query"}}

    # Query: users
    if "users" in query_text and "mutation" not in query_text.lower():
        return {"data": {"users": list(USERS.values())}}

    # Query: user(id: ...)
    user_match = re.search(r'user\s*\(\s*id\s*:\s*"?(\w+)"?\s*\)', query_text)
    if user_match and "mutation" not in query_text.lower():
        uid = user_match.group(1)
        user = USERS.get(uid)
        return {"data": {"user": user}}

    # Query: secretNotes (no auth check! - intentionally vulnerable)
    if "secretNotes" in query_text and "mutation" not in query_text.lower():
        notes = [
            {"id": "1", "content": "Admin password is Sup3rS3cret!", "author": "charlie"},
            {"id": "2", "content": "AWS key: AKIA1234567890ABCDEF", "author": "charlie"},
            {"id": "3", "content": "Database backup at s3://internal-backups/", "author": "charlie"},
        ]
        return {"data": {"secretNotes": notes}}

    # Query: debugInfo (no auth check!)
    if "debugInfo" in query_text and "mutation" not in query_text.lower():
        return {"data": {"debugInfo": {
            "version": "1.0.3-beta",
            "environment": "production",
            "database": "postgres://admin:dbpass123@db.internal:5432/production"
        }}}

    # Mutation: createUser (no auth required - vulnerable!)
    if "createUser" in query_text:
        global REG_COUNTER
        username_match = re.search(r'username\s*:\s*"([^"]*)"', query_text)
        email_match = re.search(r'email\s*:\s*"([^"]*)"', query_text)
        username = username_match.group(1) if username_match else "test"
        email = email_match.group(1) if email_match else "test@test.com"
        REG_COUNTER += 1
        new_user = {"id": REG_COUNTER, "username": username, "email": email,
                     "role": "user", "balance": 0, "plan": "free"}
        return {"data": {"createUser": new_user}}

    # Mutation: deleteUser (no auth check - vulnerable!)
    if "deleteUser" in query_text:
        return {"data": {"deleteUser": True}}

    # Mutation: updateRole (no auth check - vulnerable!)
    if "updateRole" in query_text:
        id_match = re.search(r'id\s*:\s*"?(\w+)"?', query_text)
        role_match = re.search(r'role\s*:\s*"([^"]*)"', query_text)
        uid = id_match.group(1) if id_match else "1"
        role = role_match.group(1) if role_match else "admin"
        user = USERS.get(uid, {"id": uid, "username": "unknown"})
        updated = dict(user)
        updated["role"] = role
        return {"data": {"updateRole": updated}}

    # Mutation: resetPassword (no auth check!)
    if "resetPassword" in query_text:
        return {"data": {"resetPassword": True}}

    # Check for field suggestions on unknown fields
    field_match = re.search(r'\{\s*(\w+)', query_text)
    if field_match:
        field_name = field_match.group(1)
        if field_name not in ["user", "users", "secretNotes", "debugInfo", "__schema", "__type", "__typename",
                               "createUser", "deleteUser", "updateRole", "resetPassword", "mutation"]:
            suggestions = graphql_field_suggestions(field_name)
            if suggestions:
                suggested_str = ", ".join(f'"{s}"' for s in suggestions[:3])
                return {"errors": [{"message": f'Cannot query field "{field_name}" on type "Query". Did you mean {suggested_str}?'}]}
            return {"errors": [{"message": f'Cannot query field "{field_name}" on type "Query".'}]}

    return {"errors": [{"message": "Unknown query"}]}


# ── JS file with hardcoded secrets ──
JS_APP_CONTENT = """
// Main application bundle - app.js
(function() {
    'use strict';

    // API Configuration
    var API_BASE = 'http://localhost:5000/api/v1';
    var api_key = 'sk_live_4eC39HqLyjWDarjtT1zdp7dc51nN2o1zX';
    var GOOGLE_API_KEY = 'AIzaSyC3LVb0e1nPkJvB8kE_dFt2q_9mR4lN5xQ';

    // Firebase Configuration
    var firebaseConfig = {
        apiKey: "AIzaSyBvR4x7mN2dKp1qLz5tY8wF3hJ9cNxQeMs",
        authDomain: "myapp-12345.firebaseapp.com",
        databaseURL: "https://myapp-12345.firebaseio.com",
        storageBucket: "myapp-12345.appspot.com",
        messagingSenderId: "123456789012",
        appId: "1:123456789012:web:abc123def456"
    };

    // Auth helper
    var AUTH_TOKEN = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwidXNlcm5hbWUiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.FAKE_SIG_HERE';
    var password = 'admin123!@#';
    var SECRET_KEY = 'my-super-secret-jwt-key-do-not-share';

    // Database connection (DEV - remove before deploy!!)
    var DB_URL = 'mongodb://admin:mongopass123@db.internal:27017/production';

    // Obfuscated admin endpoint
    var adminUrl = atob('aHR0cDovL2xvY2FsaG9zdDo1MDAwL2FwaS9hZG1pbi91c2Vycw==');

    // Internal endpoints
    var endpoints = {
        users: '/api/v1/users',
        admin: '/api/v1/admin/dashboard',
        internal: 'http://192.168.1.100:8080/internal/metrics',
        debug: 'http://localhost:5000/api/debug'
    };

    // Stripe keys
    var STRIPE_KEY = 'pk_live_51HG3eICZTW6g8F7qKxwQWert';

    // AWS (oops)
    var AWS_ACCESS = 'AKIAIOSFODNN7EXAMPLE1';

    // OAuth
    var CLIENT_SECRET = 'dGhpc19pc19hX2Zha2Vfc2VjcmV0X2tleQ';
    var client_id = 'app_client_12345abcdef';

    console.log('App initialized with key:', api_key.substring(0, 10) + '...');
})();
//# sourceMappingURL=app.js.map
""".strip()


class VulnHandler(BaseHTTPRequestHandler):
    """Vulnerable API request handler."""

    def log_message(self, format, *args):
        """Suppress default logging."""
        pass

    def _send_json(self, data, status=200, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Forwarded-For, X-Real-IP")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def _send_html(self, html, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(html.encode())

    def _send_js(self, content, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/javascript")
        self.end_headers()
        self.wfile.write(content.encode())

    def _read_body(self):
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            return self.rfile.read(content_length)
        return b""

    def _get_user_id_from_path(self, path):
        """Extract user ID from path like /api/v1/users/123"""
        match = re.search(r'/api/v1/users/(\w+)', path)
        if match:
            return match.group(1)
        return None

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.end_headers()

    def do_HEAD(self):
        """HEAD requests - same routing as GET but no body."""
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/static/js/app.js" or path == "/static/js/app.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
        elif path.startswith("/api/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        # ── Homepage with JS links ──
        if path == "/" or path == "":
            html = """<!DOCTYPE html>
<html>
<head><title>Vulnerable App</title></head>
<body>
<h1>Welcome to VulnApp</h1>
<script src="/static/js/app.js"></script>
</body>
</html>"""
            self._send_html(html)

        # ── JS files ──
        elif path == "/static/js/app.js":
            self._send_js(JS_APP_CONTENT)

        elif path == "/static/js/app.js.map":
            # Source map with even more secrets!
            source_map = json.dumps({
                "version": 3,
                "sources": ["src/config.js", "src/auth.js"],
                "mappings": "AAAA",
                "sourcesContent": [
                    "// Config\nvar SECRET_KEY = 'production-secret-key-never-share';\nvar password = 'SuperS3cretP@ss!';\nvar api_key = 'sk_live_4eC39HqLyjWDarjtT1zdp7dc51nN2o1zX';",
                    "// Auth\nvar JWT_SECRET = 'apisecret123';\nvar ADMIN_TOKEN = 'Bearer super-admin-token-xyz';"
                ]
            })
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(source_map.encode())

        # ── GraphQL via GET ──
        elif path == "/graphql":
            query = params.get("query", [None])[0]
            if query:
                result = execute_graphql(query)
                self._send_json(result)
            else:
                self._send_json({"errors": [{"message": "No query provided"}]}, 400)

        # ── REST API: User profiles (IDOR vulnerable) ──
        elif re.match(r'/api/v1/users/\w+(/profile)?$', path):
            uid = self._get_user_id_from_path(path)
            # No auth check! Any user can access any profile (IDOR)
            user = USERS.get(uid)
            if user:
                self._send_json({"data": user, "token": make_jwt({"sub": uid, "role": user["role"]})})
            else:
                self._send_json({"error": "User not found"}, 404)

        # ── REST API: List all users ──
        elif path == "/api/v1/users":
            self._send_json({"data": list(USERS.values())})

        # ── Admin endpoints (no auth check - BFLA vuln) ──
        elif path == "/api/admin/users" or path == "/api/admin":
            self._send_json({"data": list(USERS.values()), "admin_panel": True, "secret": "admin-panel-is-open"})

        elif path == "/api/internal/users":
            self._send_json({"data": list(USERS.values()), "internal": True})

        elif path == "/api/debug":
            self._send_json({"debug": True, "database": "postgres://admin:pass@localhost/app",
                            "jwt_secret": JWT_SECRET, "env": "production"})

        elif path == "/api/config":
            self._send_json({"config": {"jwt_secret": JWT_SECRET, "db_host": "db.internal",
                            "admin_email": "admin@example.com"}})

        elif path == "/api/v2/users":
            # v2 endpoint exists and is accessible
            self._send_json({"data": list(USERS.values()), "api_version": "v2"})

        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_body()

        # ── GraphQL ──
        if path == "/graphql":
            content_type = self.headers.get("Content-Type", "")

            if "application/json" in content_type:
                try:
                    data = json.loads(body)
                except json.JSONDecodeError:
                    self._send_json({"errors": [{"message": "Invalid JSON"}]}, 400)
                    return

                # Support batched queries
                if isinstance(data, list):
                    results = []
                    for item in data:
                        query = item.get("query", "")
                        variables = item.get("variables")
                        results.append(execute_graphql(query, variables))
                    self._send_json(results)
                    return

                query = data.get("query", "")
                variables = data.get("variables")
                result = execute_graphql(query, variables)
                self._send_json(result)

            elif "application/graphql" in content_type:
                query = body.decode(errors="replace")
                result = execute_graphql(query)
                self._send_json(result)

            elif "application/x-www-form-urlencoded" in content_type:
                params = parse_qs(body.decode(errors="replace"))
                query = params.get("query", [""])[0]
                result = execute_graphql(query)
                self._send_json(result)

            else:
                # Try JSON anyway
                try:
                    data = json.loads(body)
                    query = data.get("query", "")
                    result = execute_graphql(query)
                    self._send_json(result)
                except (json.JSONDecodeError, AttributeError):
                    self._send_json({"errors": [{"message": "Unsupported content type"}]}, 415)

        # ── REST API: Register (mass assignment vulnerable) ──
        elif path == "/api/v1/register":
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON"}, 400)
                return

            global REG_COUNTER
            REG_COUNTER += 1

            # Vulnerable: blindly accept ALL fields from user input
            new_user = {
                "id": REG_COUNTER,
                "username": data.get("username", "newuser"),
                "email": data.get("email", ""),
                "password": data.get("password", ""),
                "role": data.get("role", "user"),
                "is_admin": data.get("is_admin", False),
                "isAdmin": data.get("isAdmin", False),
                "admin": data.get("admin", False),
                "user_type": data.get("user_type", "user"),
                "permissions": data.get("permissions", ["read"]),
                "verified": data.get("verified", False),
                "email_verified": data.get("email_verified", False),
                "balance": data.get("balance", 0),
                "credits": data.get("credits", 0),
                "plan": data.get("plan", "free"),
                "level": data.get("level", 1),
                "tier": data.get("tier", "free"),
                "superuser": data.get("superuser", False),
                "staff": data.get("staff", False),
                "moderator": data.get("moderator", False),
                "privilege": data.get("privilege", "basic"),
                "discount": data.get("discount", 0),
                "active": data.get("active", True),
                "banned": data.get("banned", False),
                "suspended": data.get("suspended", False),
                "approved": data.get("approved", False),
                "group": data.get("group", "users"),
                "subscription": data.get("subscription", "free"),
                "userType": data.get("userType", "user"),
                "emailVerified": data.get("emailVerified", False),
                "price": data.get("price", 0),
                "amount": data.get("amount", 0),
            }

            # Also accept nested objects
            if "user" in data and isinstance(data["user"], dict):
                new_user["user"] = data["user"]
            if "profile" in data and isinstance(data["profile"], dict):
                new_user["profile"] = data["profile"]
            if "account" in data and isinstance(data["account"], dict):
                new_user["account"] = data["account"]
            if "__proto__" in data:
                new_user["__proto__"] = data["__proto__"]
            if "constructor" in data:
                new_user["constructor"] = data["constructor"]

            # Accept arrays
            if "roles" in data and isinstance(data["roles"], list):
                new_user["roles"] = data["roles"]
            if "groups" in data and isinstance(data["groups"], list):
                new_user["groups"] = data["groups"]
            if "scopes" in data and isinstance(data["scopes"], list):
                new_user["scopes"] = data["scopes"]

            # Remove password from response
            response_user = {k: v for k, v in new_user.items() if k != "password"}
            REGISTERED_USERS[str(REG_COUNTER)] = new_user

            token = make_jwt({"sub": str(REG_COUNTER), "role": new_user.get("role", "user")})
            self._send_json({"data": response_user, "token": token}, 201)

        # ── REST API: User profile actions ──
        elif re.match(r'/api/v1/users/\w+', path):
            uid = self._get_user_id_from_path(path)
            user = USERS.get(uid)
            if not user:
                self._send_json({"error": "User not found"}, 404)
                return
            # POST to user endpoint - treat like update (BFLA: any verb works)
            try:
                data = json.loads(body)
                updated = dict(user)
                updated.update(data)
                self._send_json({"data": updated})
            except json.JSONDecodeError:
                self._send_json({"data": user})

        else:
            self._send_json({"error": "Not found"}, 404)

    def do_PUT(self):
        self._handle_update()

    def do_PATCH(self):
        self._handle_update()

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # DELETE is allowed on user endpoints without auth (BFLA)
        if re.match(r'/api/v1/users/\w+', path):
            uid = self._get_user_id_from_path(path)
            user = USERS.get(uid)
            if user:
                self._send_json({"data": {"deleted": True, "user_id": uid}})
            else:
                self._send_json({"error": "User not found"}, 404)
        else:
            self._send_json({"error": "Not found"}, 404)

    def _handle_update(self):
        """Handle PUT/PATCH - vulnerable to mass assignment."""
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_body()

        if path == "/api/v1/profile" or re.match(r'/api/v1/users/\w+(/profile)?$', path):
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON"}, 400)
                return

            uid = self._get_user_id_from_path(path) or "1"
            user = USERS.get(uid, {"id": int(uid), "username": "user", "email": "user@test.com",
                                    "role": "user", "is_admin": False, "balance": 0, "plan": "free"})

            # Vulnerable: accept ALL fields blindly
            updated = dict(user)
            for key, value in data.items():
                updated[key] = value

            # Also handle nested
            if "user" in data and isinstance(data["user"], dict):
                updated["user"] = data["user"]
            if "profile" in data and isinstance(data["profile"], dict):
                updated["profile"] = data["profile"]
            if "account" in data and isinstance(data["account"], dict):
                updated["account"] = data["account"]
            if "__proto__" in data:
                updated["__proto__"] = data["__proto__"]
            if "constructor" in data:
                updated["constructor"] = data["constructor"]

            # Accept arrays
            if "roles" in data and isinstance(data["roles"], list):
                updated["roles"] = data["roles"]
            if "groups" in data and isinstance(data["groups"], list):
                updated["groups"] = data["groups"]
            if "scopes" in data and isinstance(data["scopes"], list):
                updated["scopes"] = data["scopes"]
            if "permissions" in data and isinstance(data["permissions"], list):
                updated["permissions"] = data["permissions"]

            self._send_json({"data": updated})
        else:
            self._send_json({"error": "Not found"}, 404)


def main():
    parser = argparse.ArgumentParser(description="Vulnerable API Test Server")
    parser.add_argument("--port", type=int, default=5000, help="Port (default: 5000)")
    parser.add_argument("--host", default="127.0.0.1", help="Host (default: 127.0.0.1)")
    args = parser.parse_args()

    server = HTTPServer((args.host, args.port), VulnHandler)
    print(f"[*] Vulnerable API server running on http://{args.host}:{args.port}")
    print(f"[*] Endpoints:")
    print(f"    GraphQL:     http://{args.host}:{args.port}/graphql")
    print(f"    JS Bundle:   http://{args.host}:{args.port}/static/js/app.js")
    print(f"    Users API:   http://{args.host}:{args.port}/api/v1/users/{{id}}")
    print(f"    Register:    http://{args.host}:{args.port}/api/v1/register")
    print(f"    Profile:     http://{args.host}:{args.port}/api/v1/profile (PUT/PATCH)")
    print(f"    Admin:       http://{args.host}:{args.port}/api/admin/users")
    print(f"[*] JWT Secret:  {JWT_SECRET}")
    print(f"[*] Alice Token: {ALICE_TOKEN[:50]}...")
    print(f"[*] Admin Token: {ADMIN_TOKEN[:50]}...")
    print(f"[*] Press Ctrl+C to stop\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        server.server_close()


if __name__ == "__main__":
    main()
