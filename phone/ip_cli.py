#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TirMux IP Changer - phone version (Termux): reconnects the router internet."""
import base64, http.client, json, os, re, ssl, sys, threading, time
import urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
WAN = "InternetGatewayDevice.WANDevice.2.WANConnectionDevice.1.WANPPPConnection.1"
UA = {"User-Agent": "Mozilla/5.0"}

class RouterError(Exception):
    pass

class HuaweiAspRouter:
    """Huawei EchoLife ONT family (safelogin.js / GetRandCount.asp)."""

    def __init__(self, gateway):
        self.gateway = gateway
        self.cookie = ""
        self.onttoken = ""
        self.logged_in = False
        ctx = ssl._create_unverified_context()
        self.conn = http.client.HTTPSConnection(gateway, 443, timeout=12, context=ctx)

    def _request(self, method, path, body=None, headers=None):
        hdrs = {"User-Agent": UA["User-Agent"], "Connection": "keep-alive",
                "Referer": f"https://{self.gateway}/"}
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if headers:
            hdrs.update(headers)
        self.conn.request(method, path, body=body, headers=hdrs)
        resp = self.conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        return resp, raw

    def login(self, username, password):
        # Token is bound to this TCP connection: keep the same socket.
        _, token = self._request("POST", "/asp/GetRandCount.asp", body="")
        token = token.lstrip("\ufeff").strip()
        time.sleep(1)
        form = urllib.parse.urlencode({
            "UserName": username,
            "PassWord": base64.b64encode(password.encode()).decode(),
            "Language": "english",
            "x.X_HW_Token": token,
        })
        resp, raw = self._request(
            "POST", "/login.cgi", body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Cookie": "Cookie=body:Language:english:id=-1"})
        cookies = resp.getheader("Set-Cookie") or ""
        location = resp.getheader("Location") or ""
        m = re.search(r"Cookie=([^;]+)", cookies)
        if m:
            self.cookie = "Cookie=" + m.group(1)
        if not self.cookie and "index" not in location:
            raise RouterError("Router login rejected - wrong password or account temporarily locked. Do not retry repeatedly.")
        _, html = self._request("GET", "/index.asp")
        m = re.search(r'id="onttoken"[^>]*value="([^"]*)"', html) or \
            re.search(r'value="([^"]*)"[^>]*id="onttoken"', html)
        self.onttoken = m.group(1) if m else ""
        if "login" in html[:2000].lower() and not self.onttoken:
            raise RouterError("Router login rejected - wrong password or account temporarily locked. Do not retry repeatedly.")
        self.logged_in = True
        return True

    def fetch(self, path):
        _, html = self._request("GET", path)
        return html

    def _rand_token(self):
        # The WAN page's own JS uses getValue('onttoken') from wan.asp.
        try:
            html = self.fetch("/html/bbsp/wan/wan.asp")
            m = re.search(r'id="onttoken"[^>]*value="([^"]*)"', html) or \
                re.search(r'value="([^"]*)"[^>]*id="onttoken"', html)
            if m and m.group(1):
                self.onttoken = m.group(1)
                return self.onttoken
        except Exception:  # noqa: BLE001
            pass
        return self.onttoken

    def set_wan_enable(self, wan_path, enable):
        token = self._rand_token()
        form = urllib.parse.urlencode({
            "x.Enable": "1" if enable else "0",
            "x.X_HW_Token": token,
        })
        path = (f"/html/bbsp/wan/set.cgi?x={wan_path}"
                "&RequestFile=html/bbsp/wan/wan.asp")
        _, raw = self._request(
            "POST", path, body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        return raw[:200]


def public_ip():
    try:
        req = urllib.request.Request("https://api.ipify.org?format=json", headers=UA)
        with urllib.request.urlopen(req, timeout=4) as r:
            return json.loads(r.read())["ip"]
    except Exception:
        return None


def main():
    import getpass
    print("TirMux IP Changer - phone version")
    print("You must be connected to the router Wi-Fi.")
    gw = input("Router address [192.168.1.1]: ").strip() or "192.168.1.1"
    user = input("Username [admin]: ").strip() or "admin"
    pw = getpass.getpass("Router password: ")
    if not pw:
        print("Password is required.")
        return
    old = public_ip()
    print(f"Current IP: {old}")
    try:
        print("Logging in to router...")
        r = HuaweiAspRouter(gw)
        r.login(user, pw)
        print("Logged in OK")
        print("Disconnecting internet...")
        r.set_wan_enable(WAN, False)
        print("Disconnected, waiting 8 seconds...")
        time.sleep(8)
        for i in range(1, 7):
            print(f"Reconnecting (try {i})...")
            try:
                r.set_wan_enable(WAN, True)
            except Exception as e:
                print(f"Reconnect try failed: {e}")
            time.sleep(6)
            ip = public_ip()
            if ip:
                print(f"Internet is back. IP: {old} -> {ip}" + (" CHANGED" if ip != old else " (same IP)"))
                return
            print("Not back yet, logging in again...")
            try:
                r = HuaweiAspRouter(gw)
                r.login(user, pw)
            except Exception as e:
                print(f"Login failed: {e}")
        print("Internet did not return after 6 tries. Enable WAN manually in the router page.")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()
