"""
IDOR Hunter - a mitmproxy addon for passive-to-active IDOR detection.

Idea: while you browse an authorized target through mitmproxy, this addon
watches every response. For each numeric id it finds (in the URL path, in the
query string, or in the request body) it fires "shadow" requests with id+1 and
id-1, then compares the shadow response against the original (baseline).

If a neighbour id returns a successful response that looks a lot like the
original (same-ish status + body length), that endpoint is probably missing an
ownership check -> potential IDOR.

IMPORTANT: this addon actively sends requests for resources you did not ask for.
Only run it against targets you are authorized to test. The domain whitelist is
mandatory on purpose: with an empty whitelist the addon does nothing.

Usage:
    mitmdump -s idor_hunter.py --set idor_config=config.yaml
"""

import json
import re
import time
import copy
from datetime import datetime, timezone

import requests
import urllib3
import yaml
from mitmproxy import ctx, http

# We pass verify=False on shadow requests (targets in testing often use
# self-signed certs). Silence the noisy per-request warning that causes.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---------------------------------------------------------------------------
# Small ANSI colour helper (no external dependency, works in any terminal).
# ---------------------------------------------------------------------------
class C:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    GREY = "\033[90m"
    BOLD = "\033[1m"


# A header we attach to our own shadow requests so we never scan them again
# (otherwise the addon would detect its own traffic and loop forever).
SHADOW_MARKER = "X-Idor-Hunter-Shadow"

# Matches a standalone run of digits, e.g. the "123" in /users/123/orders.
DIGITS_RE = re.compile(r"\d+")


class IdorHunter:
    def __init__(self):
        # Defaults; overridden by the YAML config in load().
        self.domain_whitelist = []
        self.id_params = ["id"]
        self.scan_url_path = True
        self.methods = ["GET", "POST", "PUT", "DELETE"]
        self.length_tolerance_pct = 10
        self.delay_ms = 0
        self.only_flag_success = True
        self.json_log = "idor_findings.json"
        # Avoid testing the exact same (method, url, id) twice in one session.
        self._seen = set()

    # -- mitmproxy lifecycle ------------------------------------------------

    def load(self, loader):
        # Register the --set idor_config=... option.
        loader.add_option(
            name="idor_config",
            typespec=str,
            default="config.yaml",
            help="Path to the IDOR Hunter YAML config file.",
        )

    def configure(self, updated):
        # Called on startup and whenever options change. Re-read the config.
        if "idor_config" not in updated:
            return
        path = ctx.options.idor_config
        try:
            with open(path, "r", encoding="utf-8") as fh:
                cfg = yaml.safe_load(fh) or {}
        except FileNotFoundError:
            ctx.log.error(f"[idor-hunter] config file not found: {path}")
            return
        except yaml.YAMLError as exc:
            ctx.log.error(f"[idor-hunter] bad YAML in {path}: {exc}")
            return

        self.domain_whitelist = cfg.get("domain_whitelist", []) or []
        self.id_params = cfg.get("id_params", ["id"]) or []
        self.scan_url_path = cfg.get("scan_url_path", True)
        self.methods = [m.upper() for m in cfg.get("methods", self.methods)]
        self.length_tolerance_pct = cfg.get("length_tolerance_pct", 10)
        self.delay_ms = cfg.get("delay_ms", 0)
        self.only_flag_success = cfg.get("only_flag_success", True)
        self.json_log = cfg.get("json_log", "idor_findings.json")

        print(f"{C.BOLD}{C.BLUE}[idor-hunter]{C.RESET} loaded config from {path}")
        if not self.domain_whitelist:
            print(
                f"{C.YELLOW}[idor-hunter] domain_whitelist is EMPTY -> "
                f"addon is idle until you add a domain.{C.RESET}"
            )
        else:
            print(f"[idor-hunter] whitelist: {', '.join(self.domain_whitelist)}")

    # -- main hook ----------------------------------------------------------

    def response(self, flow: http.HTTPFlow):
        """Runs after each response. This is where we decide whether to scan."""
        # Never scan our own shadow traffic.
        if SHADOW_MARKER in flow.request.headers:
            return

        if not self._in_scope(flow):
            return

        baseline_status = flow.response.status_code
        baseline_len = len(flow.response.content or b"")

        # Collect every (location, id) candidate, then test each one.
        for location, original_id in self._find_ids(flow):
            for delta in (+1, -1):
                neighbour = original_id + delta
                if neighbour < 0:
                    continue
                key = (flow.request.method, flow.request.pretty_url, location, neighbour)
                if key in self._seen:
                    continue
                self._seen.add(key)
                self._test_neighbour(
                    flow, location, original_id, neighbour,
                    baseline_status, baseline_len,
                )
                if self.delay_ms:
                    time.sleep(self.delay_ms / 1000.0)

    # -- scope / filtering --------------------------------------------------

    def _in_scope(self, flow: http.HTTPFlow) -> bool:
        if flow.request.method not in self.methods:
            return False
        host = flow.request.pretty_host
        # Whitelist match: exact host or a subdomain of a whitelisted domain.
        for dom in self.domain_whitelist:
            if host == dom or host.endswith("." + dom):
                return True
        return False

    # -- id discovery -------------------------------------------------------

    def _find_ids(self, flow: http.HTTPFlow):
        """Yield (location_label, numeric_id) pairs found in this request."""
        req = flow.request

        # 1) Numbers in the URL path, e.g. /api/users/123
        if self.scan_url_path:
            for m in DIGITS_RE.finditer(req.path.split("?")[0]):
                yield (f"path:{m.start()}", int(m.group()))

        # 2) Query string parameters whose name is in id_params
        for name, value in req.query.items(multi=True):
            if name in self.id_params and value.isdigit():
                yield (f"query:{name}", int(value))

        # 3) Body parameters (form-urlencoded or JSON) named like an id
        ctype = req.headers.get("content-type", "")
        if "application/json" in ctype:
            try:
                body = json.loads(req.get_text() or "{}")
            except (ValueError, TypeError):
                body = {}
            if isinstance(body, dict):
                for name in self.id_params:
                    val = body.get(name)
                    if isinstance(val, int):
                        yield (f"json:{name}", val)
                    elif isinstance(val, str) and val.isdigit():
                        yield (f"json:{name}", int(val))
        elif "application/x-www-form-urlencoded" in ctype:
            for name, value in req.urlencoded_form.items(multi=True):
                if name in self.id_params and value.isdigit():
                    yield (f"form:{name}", int(value))

    # -- shadow request + comparison ---------------------------------------

    def _build_shadow_url(self, flow, location, original_id, neighbour):
        """Return a copy of the request's URL/body with the id swapped out."""
        req = flow.request
        url = req.pretty_url
        new_body = req.get_text()

        kind, _, label = location.partition(":")

        if kind == "path":
            # Replace only the digit run at the recorded offset in the path.
            offset = int(label)
            path = req.path.split("?")[0]
            # Re-find the run that starts at this offset to be safe.
            for m in DIGITS_RE.finditer(path):
                if m.start() == offset and int(m.group()) == original_id:
                    new_path = path[:m.start()] + str(neighbour) + path[m.end():]
                    url = url.replace(path, new_path, 1)
                    break
        elif kind == "query":
            url = url.replace(
                f"{label}={original_id}", f"{label}={neighbour}", 1
            )
        elif kind == "json":
            try:
                body = json.loads(new_body or "{}")
                body[label] = neighbour
                new_body = json.dumps(body)
            except (ValueError, TypeError):
                pass
        elif kind == "form":
            new_body = (new_body or "").replace(
                f"{label}={original_id}", f"{label}={neighbour}", 1
            )

        return url, new_body

    def _test_neighbour(self, flow, location, original_id, neighbour,
                        baseline_status, baseline_len):
        req = flow.request
        url, body = self._build_shadow_url(flow, location, original_id, neighbour)

        # Copy headers but strip ones that would break a replay, and add our
        # marker so the addon ignores this request when it comes back.
        headers = dict(req.headers)
        for h in ("content-length", "host"):
            headers.pop(h, None)
            headers.pop(h.title(), None)
        headers[SHADOW_MARKER] = "1"

        try:
            resp = requests.request(
                method=req.method,
                url=url,
                headers=headers,
                data=body.encode() if body else None,
                allow_redirects=False,
                timeout=10,
                verify=False,  # target may use a self-signed cert in testing
            )
        except requests.RequestException as exc:
            print(f"{C.GREY}[idor-hunter] shadow request failed: {exc}{C.RESET}")
            return

        shadow_status = resp.status_code
        shadow_len = len(resp.content)

        flagged = self._is_suspicious(
            baseline_status, baseline_len, shadow_status, shadow_len
        )
        self._report(
            flow, location, original_id, neighbour,
            baseline_status, baseline_len, shadow_status, shadow_len, flagged,
        )

    def _is_suspicious(self, base_status, base_len, shadow_status, shadow_len) -> bool:
        """Heuristic: neighbour id returned something that looks like real data."""
        # If configured, only flag when the shadow response itself succeeded.
        if self.only_flag_success and not (200 <= shadow_status < 300):
            return False
        # A 2xx with a body roughly the same size as the original is the
        # classic IDOR signal: the endpoint served someone else's object.
        if 200 <= shadow_status < 300 and base_len > 0:
            diff_pct = abs(shadow_len - base_len) / base_len * 100
            if diff_pct <= self.length_tolerance_pct:
                return True
        return False

    # -- output -------------------------------------------------------------

    def _report(self, flow, location, original_id, neighbour,
                base_status, base_len, shadow_status, shadow_len, flagged):
        url = flow.request.pretty_url
        method = flow.request.method

        if flagged:
            tag = f"{C.RED}{C.BOLD}[POTENTIAL IDOR]{C.RESET}"
        else:
            tag = f"{C.GREEN}[ok]{C.RESET}"

        print(
            f"{tag} {method} {url}\n"
            f"    {C.GREY}loc={location} id {original_id} -> {neighbour} | "
            f"baseline {base_status}/{base_len}b  shadow {shadow_status}/{shadow_len}b{C.RESET}"
        )

        # Always write findings to the JSON log (flagged or not) so you have a
        # full record of what was tested. You can grep for "flagged": true.
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "url": url,
            "location": location,
            "original_id": original_id,
            "neighbour_id": neighbour,
            "baseline_status": base_status,
            "baseline_length": base_len,
            "shadow_status": shadow_status,
            "shadow_length": shadow_len,
            "flagged": flagged,
        }
        try:
            with open(self.json_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        except OSError as exc:
            print(f"{C.GREY}[idor-hunter] could not write json log: {exc}{C.RESET}")


# mitmproxy looks for a module-level `addons` list.
addons = [IdorHunter()]
