#!/usr/bin/env python3
"""JP/KR subscription. Adapted from erick-hj010/vpngate-auto-sub v0.5.0 (MIT).
Only the published VPN Gate feed is used. No private profiles or local keys.
"""
import ipaddress
import base64, csv, hashlib, io, re, sys, json, os, time
import urllib.request

API_URLS = ("https://www.vpngate.net/api/iphone/",)
FETCH_TIMEOUT = 30          # seconds per attempt, for the online CSV fetch
BATCH_MAX = 100             # ip-api /batch hard limit per request
CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip_check_cache.json")
CACHE_TTL = 6 * 3600


CHECK_ENABLED = os.environ.get("VPNGATE_IP_CHECK", "1") != "0"
CHECK_BUDGET = float(os.environ.get("VPNGATE_IP_CHECK_BUDGET")
                     or os.environ.get("VPNGATE_CHECK_BUDGET", "25"))  # seconds, whole check stage


def fetch_csv_text(csv_path):
    """Return the raw VPN Gate CSV text, from a local snapshot or online.
    Online fetch failure is fatal: exit non-zero instead of silently reusing
    stale data (stale nodes are worse than a loud failure -- cron keeps the
    last good subscription because we never overwrite on failure)."""
    if csv_path:
        with open(csv_path, "rb") as f:
            return f.read().decode("utf-8", errors="replace")
    last_err = None
    for url in API_URLS:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as e:
            last_err = e
            print("WARN: fetch from %s failed (%s)" % (url, e), file=sys.stderr)
    print("ERROR: failed to fetch VPN Gate list from all endpoints: %s" % last_err,
          file=sys.stderr)
    sys.exit(1)


def parse_rows(raw, country):
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for r in reader:
        if r.get("CountryShort") != country:
            continue
        try:
            score = int(r["Score"]); speed = int(r["Speed"]); sess = int(r["NumVpnSessions"])
        except Exception:
            continue
        rows.append((score, speed, sess, r))
    rows.sort(key=lambda x: -x[0])
    # The same physical server sometimes appears as several rows (same IP,
    # different ports/hostnames). Keep only the highest-Score row per IP so one
    # box cannot eat several pool slots (and one IP is reputation-checked once).
    seen = set()
    deduped = []
    for item in rows:
        ip = item[3].get("IP")
        if ip in seen:
            continue
        seen.add(ip)
        deduped.append(item)
    return deduped


# ---------------- fast IP reputation check (single source: ip-api.com batch) ----------------

def _load_cache():
    try:
        with open(CACHE_PATH) as f:
            return json.load(f)
    except Exception:
        return {}

def _save_cache(cache):
    # Prune expired entries on save so the file cannot grow without bound,
    # and write atomically so overlapping cron runs cannot corrupt it.
    now = time.time()
    cache = {ip: ent for ip, ent in cache.items()
             if now - ent.get("ts", 0) < CACHE_TTL}
    # Temp name carries the pid: two country runs in the same cron minute would
    # otherwise share one .tmp and stomp each other. Clean up on failure.
    tmp = "%s.tmp.%d" % (CACHE_PATH, os.getpid())
    try:
        with open(tmp, "w") as f:
            json.dump(cache, f)
        os.replace(tmp, CACHE_PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass

def ip_check(ips):
    """Return (verdicts, degraded, elapsed).
    verdicts: ip -> {"flagged": bool, "proxy": bool, "hosting": bool} or None if unknown.
    flagged = hosting ONLY (soft rule, 2026-12-09); proxy is kept as a separate field
    and only demotes within the main pool. Any failure -> all unknown + degraded=True.
    """
    t0 = time.monotonic()
    ips = list(dict.fromkeys(ips))  # one verdict per unique IP, however often listed
    verdicts = {ip: None for ip in ips}
    if not CHECK_ENABLED:
        print("WARN: IP check disabled via VPNGATE_IP_CHECK=0; ranking by Score only",
              file=sys.stderr)
        return verdicts, True, 0.0
    cache = _load_cache()
    now = time.time()
    todo = []
    for ip in ips:
        ent = cache.get(ip)
        if ent and now - ent.get("ts", 0) < CACHE_TTL:
            v = dict(ent["v"])
            v["flagged"] = bool(v.get("hosting"))  # normalize pre-soft-rule cache entries
            verdicts[ip] = v
        else:
            todo.append(ip)
    if todo:
        try:
            for i in range(0, len(todo), BATCH_MAX):
                chunk = todo[i:i + BATCH_MAX]
                body = json.dumps([{"query": ip} for ip in chunk]).encode()
                # ip-api's free tier is plain HTTP only (HTTPS is a paid
                # feature). Accepted: verdicts only affect ranking, never
                # admission to execute anything; a spoofed answer can at
                # worst mis-rank nodes for one cycle.
                req = urllib.request.Request(
                    "http://ip-api.com/batch?fields=query,status,proxy,hosting",
                    data=body, headers={"Content-Type": "application/json"})
                timeout = max(1.0, min(15.0, CHECK_BUDGET - (time.monotonic() - t0)))
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if not isinstance(data, list):
                    raise ValueError("ip-api batch returned non-list: %s"
                                     % type(data).__name__)
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    ip = item.get("query")
                    if ip in verdicts and item.get("status") == "success":
                        v = {"flagged": bool(item.get("hosting")),
                             "proxy": bool(item.get("proxy")),
                             "hosting": bool(item.get("hosting"))}
                        verdicts[ip] = v
                        cache[ip] = {"ts": now, "v": v}
            _save_cache(cache)
        except Exception as e:
            print("WARN: IP check failed (%s); ranking by Score only" % e, file=sys.stderr)
            return {ip: None for ip in ips}, True, time.monotonic() - t0
    elapsed = time.monotonic() - t0
    degraded = any(v is None for v in verdicts.values())
    if degraded:
        print("WARN: IP check partial (some IPs unknown); unknown IPs rank between "
              "clean and flagged", file=sys.stderr)
    return verdicts, degraded, elapsed


def parse_ovpn(b64):
    cfg = base64.b64decode(b64).decode("utf-8", errors="replace")
    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else 1194,
        "proto": (proto.group(1).lower() if proto else "tcp"),
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"), "cert": block("cert"), "key": block("key"),
    }

def yq(s, indent):
    pad = " " * indent
    return "\n".join(pad + l for l in s.splitlines())


def clean_name_part(s, limit=24):
    """Whitelist-clean a node-supplied string for use inside a quoted YAML
    name: quotes/backslashes/control chars from a hostile or odd HostName
    must not break (or inject into) the generated config."""
    s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or ""))
    s = re.sub(r"-{2,}", "-", s).strip("-._")[:limit].strip("-._")
    return s or "node"


def node_name(country, r):
    """The ONE node naming rule (build_clash + harvest share it): cleaned
    hostname truncated to 24 chars PLUS a 4-hex suffix hashed from IP +
    full hostname, so same-prefix nodes never collide after truncation
    (Mihomo rejects/overwrites duplicate proxy names)."""
    host = str(r.get("HostName", "")).replace("public-vpn", "pubvpn")
    suffix = hashlib.sha1(
        ("%s|%s" % (r.get("IP", ""), host)).encode()).hexdigest()[:4]
    return "%s-%s-%s" % (country, clean_name_part(host), suffix)


_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def safe_token(s):
    """True if a node-supplied scalar (server/cipher/auth) is safe to emit
    unquoted into YAML; anything else means skip the node, not sanitize
    silently into a different value."""
    return bool(s) and bool(_TOKEN_RE.match(str(s)))


def build_country_pool(raw, country, top_n):
    """Rank filtered endpoints from a single country."""
    rows = parse_rows(raw, country)
    # Accept standard volunteer hostnames only. Accept only public IPv4 destinations
    # exactly matching the server in the feed. Never run or copy .ovpn directives.
    candidates = []
    for item in rows:
        r = item[3]
        if not re.fullmatch(r"vpn[0-9]+", r["HostName"].lower()):
            continue
        try:
            ip = ipaddress.IPv4Address(r["IP"])
            o = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
            if not ip.is_global or ip.is_multicast or o['server'] != str(ip):
                continue
            if not 0 < o['port'] < 65536 or o['proto'] != 'tcp':
                continue
            if not all(safe_token(o[k]) for k in ('auth','cipher')):
                continue
            if not all(o[k] and re.fullmatch(r"-----BEGIN (CERTIFICATE|RSA PRIVATE KEY|PRIVATE KEY)-----\s+[a-zA-Z0-9+/=\s]+-----END \1-----",o[k]) for k in ('ca','cert','key')):
                continue
            # VPN Gate publishes one common sample client key. Fail if it changes.
            if hashlib.sha256(o['key'].replace('\r','').encode()).hexdigest() != '37efe8bd29b16111c9d01a6b3a19c44bbe96e79aaaf976dff358aee0a9209e71':
                continue
        except (KeyError, ValueError, TypeError):
            continue
        candidates.append(item)
    rows = candidates[:top_n + 24]
    verdicts, check_degraded, check_elapsed = ip_check([r["IP"] for (_, _, _, r) in rows])

    def _tier(item):
        """0 clean (proxy&hosting false) -> 1 proxy-only (demoted, stays in main pool)
        -> 2 unknown (check degraded) -> 3 hosting=true (hard flag, spare tier)."""
        v = verdicts.get(item[3]["IP"])
        if v is None:
            return 2
        if v["hosting"]:
            return 3
        return 1 if v["proxy"] else 0

    # Exclude known hosting networks. Unknown networks rank last.
    ordered = sorted(rows, key=lambda x: (_tier(x), -x[0]))
    main_pool = [x for x in ordered if _tier(x) < 3][:top_n]
    rows = main_pool

    proxies = []
    names = []
    for _, _, _, r in rows:
        try:
            o = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception as e:
            print("skip", r["HostName"], e, file=sys.stderr); continue
        if not o["server"] or not o["ca"]:
            print("skip incomplete", r["HostName"], file=sys.stderr); continue
        if not all(safe_token(o[k]) for k in ("server", "cipher", "auth")):
            print("skip unsafe yaml field", r["HostName"], file=sys.stderr)
            continue
        name = node_name(country, r)
        names.append(name)
        p = []
        p.append('  - name: "%s"' % name)
        p.append("    type: openvpn")
        p.append("    server: %s" % o["server"])
        p.append("    port: %d" % o["port"])
        p.append("    proto: %s" % o["proto"])
        p.append("    udp: false")
        p.append('    username: "vpn"')
        p.append('    password: "vpn"')
        p.append("    cipher: %s" % o["cipher"])
        # Only the node's own declared cipher: Mihomo 1.19.34 uses the
        # first data-ciphers entry, so listing GCM ahead of a CBC node's
        # cipher handshakes fine but blackholes all data traffic
        # (verified 2026-12-10: GCM-first = dial timeout, CBC = works).
        p.append("    data-ciphers: [%s]" % o["cipher"])
        p.append("    data-ciphers-fallback: %s" % o["cipher"])
        p.append("    auth: %s" % o["auth"])
        p.append('    comp-lzo: "no"')
        p.append("    ca: |")
        p.append(yq(o["ca"], 6))
        if o["cert"]:
            p.append("    cert: |")
            p.append(yq(o["cert"], 6))
        if o["key"]:
            p.append("    key: |")
            p.append(yq(o["key"], 6))
        proxies.append("\n".join(p))

    if not names:
        print("WARN: no usable %s nodes in this run" % country, file=sys.stderr)

    return proxies, names, check_degraded



def main():
    raw = fetch_csv_text(None)
    if not raw.startswith("*vpn_servers") or len(raw) > 8_000_000:
        raise ValueError("Invalid VPN Gate response")
    out_path = 'jp-kr.yaml'
    all_proxies, all_names, per_country = [], [], {}
    for c in ('JP','KR'):
        blocks, names, degraded = build_country_pool(raw,c,8)
        print(c, len(names), "nodes, IP classification incomplete:",degraded)
        if not names:
            raise RuntimeError("Empty country group, keeping previous file")
        per_country[c] = names
        all_proxies.extend(blocks)
        all_names.extend(names)
    if len(set(all_names)) != len(all_names):
        raise ValueError("Duplicate node names")

    def group_list(names):
        return "\n".join('      - "%s"' % n for n in names)

    groups = []
    auto_names = []
    for country in per_country:
        names = per_country[country]
        if not names:
            continue
        gname = "自动切换-%s" % country
        auto_names.append(gname)
        groups.append("""  - name: "%s"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    timeout: 15000
    tolerance: 80
    lazy: true
    proxies:
%s""" % (gname, group_list(names)))
    members = all_names
    groups.append("""  - name: "自动切换"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    timeout: 15000
    lazy: false
    proxies:
%s
      - REJECT""" % group_list(members))
    sel_members = ["自动切换"] + auto_names
    groups.append("""  - name: "节点选择"
    type: select
    proxies:
%s
%s""" % (group_list(sel_members), group_list(all_names)))

    yaml = """allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - https://8.8.8.8/dns-query#节点选择
    - https://1.1.1.1/dns-query#节点选择
  proxy-server-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  default-nameserver:
    - 223.5.5.5

proxies:
%s

proxy-groups:
%s

rules:
  - MATCH,节点选择
""" % ("\n".join(all_proxies),
       "\n".join(groups))

    tmp_out = "%s.tmp.%d" % (out_path, os.getpid())
    try:
        with open(tmp_out, "w", encoding="utf-8", newline="\n") as f:
            f.write(yaml)
        os.replace(tmp_out, out_path)
    except Exception:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise

if __name__ == "__main__":
    main()
