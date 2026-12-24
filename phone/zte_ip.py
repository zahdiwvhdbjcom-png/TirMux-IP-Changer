#!/usr/bin/env python3
"""TirMux IP Changer - ZTE version (Termux).

Logs in to a ZTE ZXHN router (tested flow for the H-series web UI,
e.g. H1601P) and reboots it so the ISP session reconnects and the
external IP usually changes. Standard library only.

Usage:
    python zte_ip.py           # login, confirm, reboot, wait for new IP
    python zte_ip.py --probe   # login only, change nothing
"""
import base64
import getpass
import hashlib
import http.cookiejar
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request

# ZTE firmware public key used to sign form POSTs (Check header).
_PUBLIC_KEY_2048_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV\n"
    "7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb\n"
    "1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9\n"
    "hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc\n"
    "fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb\n"
    "GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w\n"
    "nwIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)


def _rsa_public_numbers(pem):
    """Extract (modulus, exponent) from a SubjectPublicKeyInfo PEM."""
    der = base64.b64decode("".join(pem.splitlines()[1:-1]))

    def read_len(buf, i):
        n = buf[i]
        i += 1
        if n < 0x80:
            return n, i
        count = n & 0x7F
        return int.from_bytes(buf[i:i + count], "big"), i + count

    def read_tlv(buf, i):
        tag = buf[i]
        length, j = read_len(buf, i + 1)
        return tag, buf[j:j + length], j + length

    _, spki, _ = read_tlv(der, 0)          # outer SEQUENCE
    _, _, pos = read_tlv(spki, 0)          # algorithm SEQUENCE
    _, bitstr, _ = read_tlv(spki, pos)     # BIT STRING
    _, rsa, _ = read_tlv(bitstr[1:], 0)    # RSAPublicKey SEQUENCE
    _, mod, pos = read_tlv(rsa, 0)
    _, exp, _ = read_tlv(rsa, pos)
    return int.from_bytes(mod, "big"), int.from_bytes(exp, "big")


def _check_header(post_data):
    digest = hashlib.sha256(post_data.encode()).hexdigest().encode()
    modulus, exponent = _rsa_public_numbers(_PUBLIC_KEY_2048_PEM)
    key_len = (modulus.bit_length() + 7) // 8
    pad_len = key_len - len(digest) - 3
    padding = bytes(b if b else 1 for b in os.urandom(pad_len))
    block = b"\x00\x02" + padding + b"\x00" + digest
    encrypted = pow(int.from_bytes(block, "big"), exponent, modulus)
    return base64.b64encode(encrypted.to_bytes(key_len, "big")).decode()


class ZteRouter:
    def __init__(self, gateway):
        self.gateway = gateway
        self.base = None
        self.guid = int(time.time() * 1000)
        jar = http.cookiejar.CookieJar()
        self.jar = jar
        ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPSHandler(context=ctx),
        )
        self.sess_token = None

    def _next_guid(self):
        self.guid += 1
        return self.guid

    def _request(self, base, path, data=None, headers=None):
        url = base + path
        body = data.encode() if isinstance(data, str) else data
        req = urllib.request.Request(url, data=body, headers={
            "User-Agent": "Mozilla/5.0",
            "Referer": base + "/",
            **(headers or {}),
        })
        with self.opener.open(req, timeout=15) as resp:
            return resp.read().decode("utf-8", "replace")

    def _detect_base(self):
        for scheme in ("https", "http"):
            base = f"{scheme}://{self.gateway}"
            try:
                self._request(base, "/?_type=loginData&_tag=login_entry")
                return base
            except Exception:
                continue
        raise RuntimeError(f"Cannot reach router at {self.gateway}")

    def login(self, username, password):
        self.base = self._detect_base()
        entry = json.loads(self._request(
            self.base, "/?_type=loginData&_tag=login_entry"))
        locking = entry.get("lockingTime", 0)
        if locking and locking != 0:
            raise RuntimeError(
                f"Router login is locked ({locking}). Wait and try again.")
        self.sess_token = entry.get("sess_token")
        if not self.sess_token:
            raise RuntimeError("No session token from router (unexpected UI).")
        token_xml = self._request(
            self.base,
            f"/?_type=loginData&_tag=login_token&_={self._next_guid()}")
        m = re.search(r"<ajax_response_xml_root>([^<]+)</ajax_response_xml_root>",
                      token_xml)
        if not m:
            m = re.search(r"(\d{4,})", token_xml)
        if not m:
            raise RuntimeError("No login token from router (unexpected UI).")
        login_token = m.group(1).strip()
        password_param = hashlib.sha256(
            (password + login_token).encode()).hexdigest()
        form = urllib.parse.urlencode({
            "action": "login",
            "Password": password_param,
            "Username": username,
            "_sessionTOKEN": self.sess_token,
        })
        result = json.loads(self._request(
            self.base, "/?_type=loginData&_tag=login_entry", data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"}))
        err = (result.get("loginErrMsg") or "").strip()
        if err:
            raise RuntimeError(f"Login rejected: {err}")
        if result.get("lockingTime", 0) not in (0, None):
            raise RuntimeError("Router login is locked. Wait and try again.")
        if result.get("sess_token"):
            self.sess_token = result["sess_token"]
        self.login_keys = sorted(result.keys())
        self.login_refresh = result.get("login_need_refresh")
        if self.login_refresh:
            try:
                self._request(self.base, "/")
            except Exception:
                pass
        return result

    def reboot(self):
        view = self._request(
            self.base,
            f"/?_type=menuView&_tag=rebootAndReset&Menu3Location=0"
            f"&_={self._next_guid()}")
        m = re.search(r"_sessionTOKEN[^A-Za-z0-9_-]*([A-Za-z0-9_-]{8,})", view)
        if m:
            self.sess_token = m.group(1)
        print(f"Debug: login keys={getattr(self, 'login_keys', [])} "
              f"view_token={'yes' if m else 'no'} "
              f"token_len={len(self.sess_token or '')} "
              f"refresh={getattr(self, 'login_refresh', None)} "
              f"cookies={[c.name for c in self.jar]} "
              f"view_len={len(view)}")
        post_data = f"IF_ACTION=Restart&Btn_restart=&_sessionTOKEN={self.sess_token}"
        raw = self._request(
            self.base,
            f"/?_type=menuData&_tag=devmgr_restartmgr_lua.lua"
            f"&_={self._next_guid()}",
            data=post_data,
            headers={
                "Check": _check_header(post_data),
                "Content-Type": "application/x-www-form-urlencoded",
            })
        m = re.search(r"<IF_ERRORSTR>([^<]*)</IF_ERRORSTR>", raw)
        if m and m.group(1) not in ("SUCC", "SUCCESS", "OK", ""):
            raise RuntimeError(f"Router refused reboot: {m.group(1)}")
        return raw[:200]


def public_ip():
    try:
        req = urllib.request.Request(
            "https://api.ipify.org?format=json",
            headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())["ip"]
    except Exception:
        return None


def main():
    probe = "--probe" in sys.argv
    print("TirMux IP Changer - ZTE version")
    print("You must be connected to the router Wi-Fi.")
    gw = input("Router address [192.168.1.1]: ").strip() or "192.168.1.1"
    user = input("Username [vodafone]: ").strip() or "vodafone"
    pw = getpass.getpass("Router password: ")
    if not pw:
        print("Password is required.")
        return
    old = public_ip()
    print(f"Current IP: {old}")
    router = ZteRouter(gw)
    try:
        print("Logging in to router...")
        router.login(user, pw)
        print("Logged in OK")
        if probe:
            print("Probe only: login works, nothing was changed.")
            return
        if "--probe8" in sys.argv:
            for tag in ["mgrAndDiag", "internet", "localnet"]:
                path = f"/?_type=menuView&_tag={tag}&Menu3Location=0"
                try:
                    body = router._request(router.base, path)
                    menus = re.findall(r'\{"id":"([A-Za-z0-9_]+)","name":"([^"]+)"\}', body)
                    tags = list(dict.fromkeys(re.findall(r'_tag=([A-Za-z0-9_.-]+)', body)))[:20]
                    print(tag, "len", len(body), "menus", menus[:20], "tags", tags)
                    print("head", " ".join(body[:140].split()))
                except Exception as e:
                    print(tag, "ERROR", e)
            return
        if "--probe7" in sys.argv:
            for path in ["/jquery/common_lib.js"]:
                body = router._request(router.base, path)
                print(path, "len", len(body))
                for label, pat in [
                    ("menu_ctx", r'.{0,60}menuView.{0,100}'),
                    ("pageurl_ctx", r'.{0,60}pageurl.{0,100}'),
                    ("tags", r'_tag=([A-Za-z0-9_.-]+)'),
                ]:
                    hits = re.findall(pat, body)
                    print(label, list(dict.fromkeys(hits))[:20])
            body = router._request(router.base, "/")
            hits = re.findall(r'\{"id":"([A-Za-z]+)","name":"([^"]+)"\}', body)
            print("menus", hits[:40])
            return
        if "--probe6" in sys.argv:
            body = router._request(router.base, "/")
            for label, pat in [
                ("pageurl", r'pageurl\s*[:=]\s*["\']([^"\']+)["\']'),
                ("mgr_ctx", r'.{0,80}mgrAndDiag.{0,120}'),
                ("menu_strs", r'["\']([A-Za-z][A-Za-z0-9_]{3,40})["\']\s*[:=]'),
            ]:
                hits = re.findall(pat, body)
                uniq = list(dict.fromkeys(hits))[:50]
                print(label, uniq)
            return
        if "--probe5" in sys.argv:
            body = router._request(router.base, "/")
            for label, pat in [
                ("menu_ctx", r'menuView&_tag=.{0,80}'),
                ("mgr", r'[A-Za-z0-9_.-]*(?:mgr|restart|reboot|devmgr)[A-Za-z0-9_.-]*'),
                ("ids", r'id=["\']([A-Za-z0-9_.-]*(?:menu|Menu|nav)[A-Za-z0-9_.-]*)["\']'),
                ("data_tag", r'data-[a-z-]*=["\']([A-Za-z0-9_.-]+)["\']'),
            ]:
                hits = re.findall(pat, body, flags=re.I)
                uniq = list(dict.fromkeys(hits))[:40]
                print(label, uniq)
            return
        if "--probe4" in sys.argv:
            body = router._request(router.base, "/")
            print(f"root len={len(body)}")
            for label, pat in [
                ("types", r'_type=([A-Za-z]+)'),
                ("tags", r'_tag=([A-Za-z0-9_.-]+)'),
                ("actions", r'IF_ACTION["\']?\s*[:=]\s*["\']([A-Za-z]+)'),
                ("token_ctx", r'_sessionTOKEN.{0,40}'),
                ("urls", r'["\'](/[^"\']{2,80})["\']'),
            ]:
                hits = re.findall(pat, body)
                if label == "token_ctx":
                    hits = [re.sub(r'[A-Za-z0-9_-]{12,}', '<val>', h) for h in hits]
                uniq = list(dict.fromkeys(hits))[:30]
                print(label, uniq)
            return
        if "--probe3" in sys.argv:
            body = router._request(router.base, "/")
            print(f"root len={len(body)}")
            for label, pat in [
                ("scripts", r'<script[^>]+src=["\']([^"\']+)'),
                ("forms", r'<form[^>]+action=["\']([^"\']*)'),
                ("tokens", r'(Frm_[A-Za-z]+|_sessionTOKEN|session_token)'),
                ("restart", r'.{0,60}(Restart|Reboot|restart|reboot).{0,60}'),
                ("gch", r'([A-Za-z0-9_./-]+\.(?:gch|ghtml|lua)[^"\' ]*)'),
            ]:
                hits = re.findall(pat, body)
                uniq = list(dict.fromkeys(hits))[:25]
                print(label, uniq)
            return
        if "--probe2" in sys.argv:
            paths = [
                "/",
                "/?_type=menuView&_tag=rebootAndReset&Menu3Location=0",
                "/?_type=vueData&_tag=vue_home_device_data_no_update_sess&IF_OP=refresh",
                "/?_type=menuData&_tag=devmgr_statusmgr_lua.lua",
                "/?_type=menuView&_tag=statusMgr&Menu3Location=0",
            ]
            for path in paths:
                try:
                    body = router._request(router.base, path)
                    head = " ".join(body[:160].split())
                    print(f"{path} -> len={len(body)} head={head!r}")
                except Exception as e:
                    print(f"{path} -> ERROR {e}")
            return
        answer = input(
            "Reboot the router now? Internet will drop for a few "
            "minutes. [y/N]: ").strip().lower()
        if answer != "y":
            print("Cancelled.")
            return
        router.reboot()
        print("Reboot sent. Waiting for internet to return...")
        for waited in range(0, 360, 10):
            time.sleep(10)
            ip = public_ip()
            if ip:
                print(f"Internet is back. IP: {old} -> {ip}"
                      + (" CHANGED" if ip != old else " (same IP)"))
                return
            print(f"Still waiting... {waited + 10}s")
        print("Internet did not return within 6 minutes. "
              "Check the router lights.")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()
