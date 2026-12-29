# IDOR Hunter

A [mitmproxy](https://mitmproxy.org/) addon that automatically hunts for
**IDOR** (Insecure Direct Object Reference) bugs while you browse an authorized
target.

As traffic passes through the proxy, the addon finds numeric object ids in the
URL path, query string, and request body. For each id it quietly sends two
"shadow" requests — one with `id + 1` and one with `id - 1` — and compares the
responses to the original. If a neighbour id returns a successful response that
looks just like yours, that endpoint is probably missing an ownership check.

![example output](demo/output.png)

> ⚠️ **Authorized testing only.** This addon *actively* requests objects that
> belong to other users. On a target you do not have permission to test, that is
> unauthorized access, not research. The domain whitelist is mandatory — with an
> empty whitelist the addon does nothing.

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
# 1. copy and edit the config (set your authorized target domains)
cp config.example.yaml config.yaml

# 2. start mitmproxy with the addon
mitmdump -s idor_hunter.py --set idor_config=config.yaml

# 3. point your browser / tool at the proxy (default 127.0.0.1:8080)
#    and browse the target normally
```

Findings print to the console (red = potential IDOR, green = looks fine) and are
also appended to `idor_findings.json`, one JSON object per line:

```bash
# show only the real hits
grep '"flagged": true' idor_findings.json
```

### Recording a GIF of the output (optional)

The repo ships a PNG screenshot. To record a live GIF of your own run, use
[vhs](https://github.com/charmbracelet/vhs) or
[asciinema](https://asciinema.org/):

```bash
asciinema rec demo.cast
# ...run mitmdump and browse the target...
# then convert with agg: agg demo.cast demo/output.gif
```

## Configuration

See `config.example.yaml`. Key options:

| Option | Meaning |
| --- | --- |
| `domain_whitelist` | **Mandatory.** Hosts to test (exact host or any subdomain). |
| `id_params` | Query/body parameter names treated as object ids. |
| `scan_url_path` | Also scan bare numbers in the path, e.g. `/users/123`. |
| `methods` | HTTP methods worth testing. |
| `length_tolerance_pct` | How much the shadow body length may differ and still "match". |
| `delay_ms` | Pause between shadow requests (raise it against rate limits). |
| `only_flag_success` | Only flag when the shadow response is `2xx`. |
| `json_log` | Path for the JSON findings log. |

## How it works

1. **`response` hook.** The addon reacts *after* each response so it knows the
   baseline (status code + body length) of the request you actually made.
2. **Scope check.** The request's host must match `domain_whitelist` and its
   method must be in `methods`; otherwise it is ignored.
3. **Id discovery.** It extracts numeric ids from three places:
   - the URL path (`/api/users/123`),
   - query parameters named in `id_params` (`?id=123`),
   - body parameters (JSON or form-urlencoded) named in `id_params`.
4. **Shadow requests.** For each id it replays the request with `id ± 1`,
   copying the original method, headers, and cookies. A special header marks
   these requests so the addon never scans its own traffic (no infinite loop).
5. **Comparison.** If a shadow request returns a `2xx` with a body length within
   `length_tolerance_pct` of the original, it is flagged as a potential IDOR —
   the server handed out an object that should not have been accessible.

A properly protected endpoint returns `401/403/404` for the neighbour id, so it
is **not** flagged. (Tested: a vulnerable `/api/users/<id>` is flagged, a
protected `/api/private/<id>` returning `403` is not.)

## Limitations

This is a **first-pass triage tool**, not a proof of exploitation. Known gaps:

- **Length-based heuristic.** It compares status + body length, not content.
  Endpoints that return the same-sized body for every id (e.g. fixed-size error
  pages that still return `200`) can produce **false positives**. Always verify
  a flagged finding by hand.
- **Numeric ids only.** UUIDs, hashids, base64 ids, and other non-sequential
  identifiers are not detected.
- **One id at a time.** It swaps a single id per request; composite keys
  (`/orgs/5/users/9`) are tested independently, not in combination.
- **No session/role awareness.** It replays with your current session. It
  cannot tell "my own object" from "someone else's object" beyond the
  status/length signal, and it does not test cross-role access.
- **State-changing methods.** `PUT`/`POST`/`DELETE` shadow requests may *modify*
  data on the target. Keep those methods out of `methods` unless you understand
  the target and have permission for it.
- **Rate limits / WAF.** Doubling every id'd request can trip rate limiting or
  bot detection. Use `delay_ms`.

## Files

| File | Purpose |
| --- | --- |
| `idor_hunter.py` | The mitmproxy addon. |
| `config.example.yaml` | Example configuration. |
| `requirements.txt` | Python dependencies. |
| `test_target.py` | Deliberately vulnerable Flask app for local testing. |

### Local self-test

```bash
# terminal 1
python3 test_target.py            # vulnerable app on :5001

# terminal 2
mitmdump -s idor_hunter.py --set idor_config=config.yaml   # whitelist 127.0.0.1

# terminal 3 (point curl at the proxy)
curl -x http://127.0.0.1:8080 http://127.0.0.1:5001/api/users/105   # -> flagged
curl -x http://127.0.0.1:8080 http://127.0.0.1:5001/api/private/100 # -> not flagged
```

## License

MIT
