#!/usr/bin/env python3
"""Fetch igareck US VLESS keys, test them with sing-box, build a Happ subscription."""
import base64
import json
import os
import random
import subprocess
import sys
import time
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

SRC_URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
]
WORK = os.path.dirname(os.path.abspath(__file__))
XRAY = os.environ.get("XRAY", os.path.join(WORK, "bin", "xray"))
WANT = 30
CANDIDATES = 240


def fetch_keys():
    keys, seen = [], set()
    for url in SRC_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            text = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
        except Exception as e:
            print(f"fetch failed {url}: {e}")
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("vless://") or line in seen:
                continue
            seen.add(line)
            u = urlparse(line)
            q = parse_qs(u.query)
            if q.get("type", ["tcp"])[0] not in ("xhttp", "ws", "httpupgrade", "grpc", "tcp", "raw"):
                continue
            if q.get("security", ["none"])[0] not in ("tls", "reality", "none"):
                continue
            keys.append(line)
    return keys


def to_xray_outbound(link, proxy):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    network = q.get("type", "tcp")
    if network == "raw":
        network = "tcp"
    security = q.get("security", "none")
    stream = {"network": network, "security": security}
    if security == "tls":
        tls = {"serverName": q.get("sni") or q.get("host") or u.hostname}
        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")
        if q.get("fp"):
            tls["fingerprint"] = q["fp"]
        if q.get("insecure") == "1" or q.get("allowInsecure") == "1":
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": q.get("sni") or u.hostname,
            "fingerprint": q.get("fp", "chrome"),
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": unquote(q.get("spx", "/")),
        }
    path = unquote(q.get("path", "/"))
    host = q.get("host", "")
    if network == "xhttp":
        stream["xhttpSettings"] = {"path": path, "host": host,
                                   "mode": q.get("mode", "auto")}
    elif network == "ws":
        stream["wsSettings"] = {"path": path, "headers": {"Host": host}}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path, "host": host}
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    if proxy:
        stream["sockopt"] = {"dialerProxy": "chain"}
    user = {"id": u.username, "encryption": q.get("encryption", "none")}
    if q.get("flow"):
        user["flow"] = q["flow"]
    return {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": u.hostname, "port": u.port or 443,
            "users": [user],
        }]},
        "streamSettings": stream,
    }


def test_one(args):
    idx, link = args
    port = 18100 + idx
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    outbounds = [to_xray_outbound(link, proxy)]
    if proxy:
        p = urlparse(proxy)
        outbounds.append({
            "tag": "chain", "protocol": "http",
            "settings": {"servers": [{"address": p.hostname, "port": p.port}]},
        })
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks"}],
        "outbounds": outbounds,
    }
    cfg_path = os.path.join(WORK, f"xray-test-{idx}.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [XRAY, "run", "-c", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.2)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        start = time.time()
        r = subprocess.run(
            ["curl", "-s", "-m", "6", "--proxy", f"socks5h://127.0.0.1:{port}",
             "-o", "/dev/null", "-w", "%{http_code}",
             "https://www.google.com/generate_204"],
            capture_output=True, text=True, env=env, timeout=20,
        )
        delay = int((time.time() - start) * 1000)
        if r.stdout.strip() == "204":
            return (delay, link)
        return None
    except Exception:
        return None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass



def speed_one(args):
    idx, link = args
    port = 18400 + idx
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    outbounds = [to_xray_outbound(link, proxy)]
    if proxy:
        p = urlparse(proxy)
        outbounds.append({"tag": "chain", "protocol": "http",
                          "settings": {"servers": [{"address": p.hostname, "port": p.port}]}})
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks"}],
           "outbounds": outbounds}
    cfg_path = os.path.join(WORK, f"xray-speed-{idx}.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([XRAY, "run", "-c", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.2)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        r = subprocess.run(
            ["curl", "-s", "-m", "25", "--proxy", f"socks5h://127.0.0.1:{port}",
             "-o", "/dev/null", "-w", "%{speed_download}",
             "https://speed.cloudflare.com/__down?bytes=3000000"],
            capture_output=True, text=True, env=env, timeout=40)
        return (float(r.stdout or 0) * 8 / 1e6, link)
    except Exception:
        return (0.0, link)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def speed_test(links):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(speed_one, enumerate(links)))
    res.sort(key=lambda x: -x[0])
    return res

def test_keys(candidates):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = [r for r in ex.map(test_one, enumerate(candidates)) if r]
    results.sort(key=lambda x: x[0])
    return results


def main():
    keys = fetch_keys()
    print(f"all xhttp/ws tls keys: {len(keys)}")
    random.seed(int(time.time()) // 3600)
    by_country = {}
    for link in keys:
        name = unquote(urlparse(link).fragment).split(",")[0].split("|")[0].strip()
        by_country.setdefault(name, []).append(link)
    candidates = []
    for name, lst in by_country.items():
        random.shuffle(lst)
        candidates.extend(lst[:30])
    random.shuffle(candidates)
    candidates = candidates[:CANDIDATES]
    print("countries:", {k: len(v) for k, v in by_country.items()})
    results = test_keys(candidates)
    print(f"working: {len(results)}")
    for delay, link in results[:WANT]:
        name = unquote(urlparse(link).fragment)
        print(f"  {delay}ms {name}")
    def country(link):
        name = unquote(urlparse(link).fragment)
        return name.split(",")[0].split("|")[0].strip()
    pool = [link for _, link in results[:70]]
    print(f"speed testing {len(pool)} servers...")
    ranked = speed_test(pool)
    for mbps, link in ranked[:35]:
        print(f"  {mbps:.1f} Mbps {unquote(urlparse(link).fragment)}")
    chosen, per_country = [], {}
    for mbps, link in ranked:
        if len(chosen) >= WANT or mbps <= 0:
            continue
        c = country(link)
        if per_country.get(c, 0) >= 6:
            continue
        chosen.append(link); per_country[c] = per_country.get(c, 0) + 1
    if len(chosen) < WANT:
        print(f"WARNING: only {len(chosen)} working keys", file=sys.stderr)
    if len(chosen) < 10:
        print(f"ABORT: only {len(chosen)} working, keeping previous subscription files", file=sys.stderr)
        return 1
    body = "#profile-title: Misty VPN\n#profile-update-interval: 12\n" + "\n".join(chosen) + "\n"
    sub = base64.b64encode(body.encode()).decode()
    with open(os.path.join(WORK, "misty-vpn.txt"), "w") as f:
        f.write(sub + "\n")
    with open(os.path.join(WORK, "keys.txt"), "w") as f:
        f.write(body)
    n = write_json_subscription(chosen)
    print(f"subscription written: {len(chosen)} keys, json profiles: {n}")
    return 0 if chosen else 1




def _profile(remarks, outbounds, routing=None, observatory=None):
    cfg = {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://8.8.8.8/dns-query", "1.1.1.1"],
                "queryStrategy": "UseIPv4"},
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1",
             "protocol": "socks", "settings": {"udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
        ],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": routing or {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"], "outboundTag": "direct"},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
            ],
        },
    }
    if observatory:
        cfg["observatory"] = observatory
    return cfg


def write_json_subscription(chosen):
    profiles = []
    auto_outbounds = []
    for i, link in enumerate(chosen[:10], 1):
        ob = to_xray_outbound(link, None)
        ob["tag"] = f"proxy-{i}"
        auto_outbounds.append(ob)
    profiles.append(_profile(
        "🌍 AUTO — лучший сервер",
        auto_outbounds,
        routing={
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "auto-balancer",
                "selector": ["proxy-"],
                "strategy": {"type": "leastPing"},
            }],
            "rules": [
                {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"], "outboundTag": "direct"},
                {"type": "field", "port": "0-65535", "balancerTag": "auto-balancer"},
            ],
        },
        observatory={
            "subjectSelector": ["proxy-"],
            "probeURL": "https://www.google.com/generate_204",
            "probeInterval": "5m",
            "enableConcurrency": True,
        },
    ))
    for link in chosen:
        name = unquote(urlparse(link).fragment) or "United States"
        ob = to_xray_outbound(link, None)
        ob["tag"] = "proxy"
        profiles.append(_profile(name, [ob]))
    with open(os.path.join(WORK, "misty-vpn.json"), "w") as f:
        json.dump(profiles, f, ensure_ascii=False, indent=2)
    return len(profiles)


if __name__ == "__main__":
    sys.exit(main())
