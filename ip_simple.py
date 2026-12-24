#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TirMux IP Simple — يفصل اتصال الإنترنت ويوصّله تاني. بس كده."""
import base64, http.client, json, os, re, ssl, sys, threading, time
import urllib.parse, urllib.request
import tkinter as tk
from tkinter import ttk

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
            raise RouterError("تسجيل دخول الراوتر اترفض — باسورد غلط أو الحساب مقفول مؤقتًا. متكررش المحاولة.")
        _, html = self._request("GET", "/index.asp")
        m = re.search(r'id="onttoken"[^>]*value="([^"]*)"', html) or \
            re.search(r'value="([^"]*)"[^>]*id="onttoken"', html)
        self.onttoken = m.group(1) if m else ""
        if "login" in html[:2000].lower() and not self.onttoken:
            raise RouterError("تسجيل دخول الراوتر اترفض — باسورد غلط أو الحساب مقفول مؤقتًا. متكررش المحاولة.")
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

def load_settings():
    try:
        return json.load(open(os.path.join(HERE, "settings.json"), encoding="utf-8"))
    except Exception:
        return {}

def save_settings(s):
    json.dump(s, open(os.path.join(HERE, "settings.json"), "w", encoding="utf-8"))

# password: DPAPI on Windows, else plain file next to tool
def save_password(pw):
    try:
        import ctypes, ctypes.wintypes as wt
        class BLOB(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("pb", ctypes.POINTER(ctypes.c_char))]
        data = pw.encode()
        buf = ctypes.create_string_buffer(data, len(data))
        inp = BLOB(len(data), buf); out = BLOB()
        if ctypes.windll.crypt32.CryptProtectData(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out)):
            blob = ctypes.string_at(out.pb, out.cb)
            open(os.path.join(HERE, "router-cred.bin"), "wb").write(blob)
            return
    except Exception:
        pass
    open(os.path.join(HERE, "router-cred.bin"), "wb").write(pw.encode())

def load_password():
    p = os.path.join(HERE, "router-cred.bin")
    if not os.path.exists(p):
        return ""
    blob = open(p, "rb").read()
    try:
        import ctypes, ctypes.wintypes as wt
        class BLOB(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("pb", ctypes.POINTER(ctypes.c_char))]
        buf = ctypes.create_string_buffer(blob, len(blob))
        inp = BLOB(len(blob), buf); out = BLOB()
        if ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out)):
            return ctypes.string_at(out.pb, out.cb).decode()
    except Exception:
        pass
    try:
        return blob.decode()
    except Exception:
        return ""


BG="#0B0F1A"; CARD="#131A2A"; CARD2="#0F1626"; RED="#E11D2E"; RED2="#FF3B4E"
TEXT="#F4F6FB"; MUTED="#8B94A7"; GREEN="#22C55E"; AMBER="#F59E0B"; LINE="#232C42"
FONT="Segoe UI"

def rounded(c, x1,y1,x2,y2,r, **kw):
    pts=[x1+r,y1,x2-r,y1,x2,y1,x2,y1+r,x2,y2-r,x2,y2,x2-r,y2,x1+r,y2,x1,y2,x1,y2-r,x1,y1+r,x1,y1]
    return c.create_polygon(pts, smooth=True, **kw)

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("TirMux IP Changer")
        try:
            self.iconbitmap(os.path.join(HERE, "app.ico"))
        except Exception:
            pass
        self.geometry("760x640"); self.minsize(760,640)
        self.configure(bg=BG)
        self.busy=False; self.pulse=0
        c=tk.Canvas(self, width=760, height=640, bg=BG, highlightthickness=0)
        c.pack(fill="both", expand=True); self.c=c
        # glow accents
        for i in range(18,0,-1):
            c.create_oval(560-i*9,-140-i*9,900+i*9,200+i*9, outline="", fill="#141B30" if i%2 else "#101728")
        try:
            self._logo = tk.PhotoImage(file=os.path.join(HERE, "app.png")).subsample(8, 8)
            c.create_image(64, 62, image=self._logo)
        except Exception:
            c.create_oval(36,34,92,90, fill=RED, outline="")
            c.create_text(64,62, text="T", fill="white", font=(FONT,26,"bold"))
        c.create_text(112,48, anchor="w", text="TirMux", fill=TEXT, font=(FONT,26,"bold"))
        c.create_text(112,78, anchor="w", text="IP CHANGER  •  DN8245V-56", fill=MUTED, font=(FONT,10,"bold"))
        rounded(c,560,42,724,82,20, fill=CARD, outline=LINE)
        self.dot=c.create_oval(580,56,594,70, fill=GREEN, outline="")
        self.status=c.create_text(604,62, anchor="w", text="جاهز", fill=TEXT, font=(FONT,12,"bold"))
        # IP card
        rounded(c,36,116,724,252,24, fill=CARD, outline=LINE)
        c.create_text(64,142, anchor="w", text="PUBLIC IP", fill=MUTED, font=(FONT,10,"bold"))
        self.ip_text=c.create_text(64,186, anchor="w", text="— . — . — . —", fill=TEXT, font=(FONT,34,"bold"))
        self.ip_sub=c.create_text(64,224, anchor="w", text="اضغط فحص أو غيّر الـ IP على طول", fill=MUTED, font=(FONT,11))
        rounded(c,560,150,696,196,16, fill=CARD2, outline=LINE)
        c.create_text(628,173, text="7_TR069_INTERNET", fill=MUTED, font=(FONT,9,"bold"))
        # steps
        self.step_ids=[]
        steps=[("1","تسجيل الدخول"),("2","فصل الاتصال"),("3","إعادة التوصيل"),("4","IP جديد")]
        for i,(n,label) in enumerate(steps):
            x=36+i*176
            card=rounded(c,x,272,x+160,340,18, fill=CARD, outline=LINE)
            circ=c.create_oval(x+16,288,x+48,320, fill=CARD2, outline=LINE)
            num=c.create_text(x+32,304, text=n, fill=MUTED, font=(FONT,13,"bold"))
            lab=c.create_text(x+58,304, anchor="w", text=label, fill=MUTED, font=(FONT,10,"bold"))
            self.step_ids.append((card,circ,num,lab))
        # settings
        rounded(c,36,360,724,452,20, fill=CARD, outline=LINE)
        s=load_settings()
        self.entries={}
        fields=[("عنوان الراوتر","gateway",s.get("gateway","192.168.1.1"),False),
                ("اسم المستخدم","username",s.get("username","admin"),False),
                ("باسورد الراوتر","password",load_password(),True)]
        for i,(label,key,val,secret) in enumerate(fields):
            x=56+i*224
            c.create_text(x,384, anchor="w", text=label, fill=MUTED, font=(FONT,10,"bold"))
            e=tk.Entry(self, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                       font=(FONT,12), show="*" if secret else "", highlightthickness=1,
                       highlightbackground=LINE, highlightcolor=RED)
            e.insert(0,val); e.place(x=x,y=398,width=200,height=36)
            self.entries[key]=e
        # buttons
        self.btn_bg=rounded(c,36,472,540,540,20, fill=RED, outline="")
        self.btn_text=c.create_text(288,506, text="⚡  غيّر الـ IP دلوقتي", fill="white", font=(FONT,17,"bold"))
        self.check_bg=rounded(c,556,472,724,540,20, fill=CARD, outline=LINE)
        self.check_text=c.create_text(640,506, text="فحص IP", fill=TEXT, font=(FONT,13,"bold"))
        for item in (self.btn_bg,self.btn_text):
            c.tag_bind(item,"<Button-1>",lambda e:self.start())
            c.tag_bind(item,"<Enter>",lambda e:c.itemconfig(self.btn_bg,fill=RED2))
            c.tag_bind(item,"<Leave>",lambda e:c.itemconfig(self.btn_bg,fill=RED))
        for item in (self.check_bg,self.check_text):
            c.tag_bind(item,"<Button-1>",lambda e:self.check())
        self.log_text=c.create_text(36,566, anchor="nw", text="", fill=MUTED, font=(FONT,10), width=688)
        c.create_text(724,618, anchor="e", text="TirMuxAi • فصل وتوصيل بس، من غير رستر", fill="#525B70", font=(FONT,9))
        self.lines=[]
        self.say("جاهز. اضغط «غيّر الـ IP دلوقتي» وسيبه يخلص.")
        threading.Thread(target=self._initial_ip,daemon=True).start()
        if "--auto" in sys.argv:
            self.after(800,self.start)

    def _initial_ip(self):
        ip=public_ip()
        if ip:
            self.after(0,lambda:(self.c.itemconfig(self.ip_text,text=ip),
                                 self.c.itemconfig(self.ip_sub,text="ده الـ IP الحالي")))

    def say(self,msg):
        line=f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line,flush=True)
        try:
            open(os.path.join(HERE,"ip-simple.log"),"a",encoding="utf-8").write(line+"\n")
        except Exception:
            pass
        self.lines=(self.lines+[line])[-3:]
        txt="\n".join(self.lines)
        self.after(0,lambda:self.c.itemconfig(self.log_text,text=txt))

    def set_status(self,text,color=GREEN):
        self.after(0,lambda:(self.c.itemconfig(self.status,text=text),
                             self.c.itemconfig(self.dot,fill=color)))

    def set_step(self,idx,state):
        # state: active / done / idle
        def apply():
            for i,(card,circ,num,lab) in enumerate(self.step_ids):
                if i<idx or state=="done" and i==idx:
                    self.c.itemconfig(circ,fill=GREEN,outline=""); self.c.itemconfig(num,text="✓",fill="white")
                    self.c.itemconfig(lab,fill=TEXT)
                elif i==idx and state=="active":
                    self.c.itemconfig(circ,fill=RED,outline=""); self.c.itemconfig(num,fill="white")
                    self.c.itemconfig(lab,fill=TEXT)
                else:
                    self.c.itemconfig(circ,fill=CARD2,outline=LINE); self.c.itemconfig(num,text=str(i+1),fill=MUTED)
                    self.c.itemconfig(lab,fill=MUTED)
        self.after(0,apply)

    def check(self):
        if self.busy: return
        self.set_status("بفحص…",AMBER)
        def work():
            ip=public_ip()
            if ip:
                self.after(0,lambda:(self.c.itemconfig(self.ip_text,text=ip),
                                     self.c.itemconfig(self.ip_sub,text="ده الـ IP الحالي")))
                self.say(f"الـ IP الحالي: {ip}"); self.set_status("جاهز")
            else:
                self.say("مش قادر أوصل للنت دلوقتي."); self.set_status("مفيش نت",RED)
        threading.Thread(target=work,daemon=True).start()

    def start(self):
        if self.busy: return
        self.busy=True
        self.c.itemconfig(self.btn_bg,fill="#7F1D24")
        self.c.itemconfig(self.btn_text,text="شغال… سيبه يخلص")
        threading.Thread(target=self.run,daemon=True).start()

    def finish(self):
        self.busy=False
        self.after(0,lambda:(self.c.itemconfig(self.btn_bg,fill=RED),
                             self.c.itemconfig(self.btn_text,text="⚡  غيّر الـ IP دلوقتي")))

    def run(self):
        gw=self.entries["gateway"].get().strip()
        user=self.entries["username"].get().strip()
        pw=self.entries["password"].get()
        save_settings({"gateway":gw,"username":user})
        if pw: save_password(pw)
        try:
            old=public_ip()
            if old:
                self.after(0,lambda:self.c.itemconfig(self.ip_text,text=old))
            self.say(f"الـ IP الحالي: {old}")
            self.set_step(0,"active"); self.set_status("بدخل الراوتر…",AMBER)
            r=HuaweiAspRouter(gw); r.login(user,pw)
            self.say("دخلت على الراوتر ✅")
            self.set_step(1,"active"); self.set_status("بفصل الاتصال…",AMBER)
            r.set_wan_enable(WAN,False)
            self.say("فصلت اتصال الإنترنت، هستنى 8 ثواني…")
            for left in range(8,0,-1):
                self.set_status(f"مفصول… {left}",RED); time.sleep(1)
            self.set_step(2,"active")
            for i in range(1,7):
                self.set_status("بوصل تاني…",AMBER)
                try:
                    r.set_wan_enable(WAN,True)
                    self.say(f"بعت أمر التوصيل (محاولة {i})")
                except Exception as e:
                    self.say(f"محاولة التوصيل {i} فشلت: {e}")
                time.sleep(6)
                ip=public_ip()
                if ip:
                    self.set_step(3,"done"); self.set_status("تم ✅")
                    self.after(0,lambda:(self.c.itemconfig(self.ip_text,text=ip),
                        self.c.itemconfig(self.ip_sub,text=f"كان {old} وبقى {ip}" if ip!=old else "رجع بنفس الـ IP")))
                    self.say(f"النت رجع ✅ الـ IP: {old} -> {ip}" + (" 🎉 اتغير" if ip!=old else " (نفس الـ IP)"))
                    return
                self.say("لسه مرجعش، هسجل دخول من جديد وأوصّل تاني…")
                try:
                    r=HuaweiAspRouter(gw); r.login(user,pw)
                except Exception as e:
                    self.say(f"تسجيل الدخول فشل: {e}")
            self.set_status("مرجعش",RED)
            self.say("النت مرجعش بعد 6 محاولات. علّم على Enable WAN في صفحة الراوتر يدويًا.")
        except Exception as e:
            self.set_status("خطأ",RED); self.say(f"خطأ: {e}")
        finally:
            self.finish()

if __name__ == "__main__":
    App().mainloop()
