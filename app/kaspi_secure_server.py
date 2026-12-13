# -*- coding: utf-8 -*-
"""Kaspi Demo Secure — қауіпсіздікті тестілеуге арналған оқу веб-қосымшасы (тек localhost).

НАЗАР АУДАРЫҢЫЗ: v1 нұсқасы ӘДЕЙІ ОСАЛ жасалған (OWASP Top 10 мысалдары). Оны тек өз компьютеріңізде,
127.0.0.1 адресінде, оқу мақсатында іске қосыңыз. Нақты Kaspi жүйесі емес; клиенттер мен ақша — жалған.

Іске қосу:  python kaspi_secure_server.py           -> v2 (қорғалған), http://127.0.0.1:8095
            python kaspi_secure_server.py --v1      -> v1 (осал)
"""
import hashlib
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY = "kaspi-demo-secret-2026"          # v1 /api/debug арқылы ашылады (A05)
MIN_AMOUNT, MAX_AMOUNT = 100, 1_000_000
MAX_FAILS, LOCK_SEC, SESSION_TTL = 5, 60, 900
AVATAR_ALLOW = ("https://cdn.kaspi-demo.kz/",)

VULNS_V1 = {
    "V01": "Логин формасында SQL Injection (сұраныс жолмен құрастырылады)",
    "V02": "Іздеуде SQL Injection (UNION арқылы құпия сөз хештері шығады)",
    "V03": "Іздеуде Reflected XSS (q параметрі HTML-ге өңделмей қойылады)",
    "V04": "Пікірлерде Stored XSS",
    "V05": "Аударымда CSRF-токен жоқ, cookie SameSite жоқ",
    "V06": "IDOR: /statement?id= бөтен шоттың үзіндісін ашады",
    "V07": "Brute force: қате құпия сөзге шектеу жоқ",
    "V08": "Сессия: болжанатын ID, HttpOnly/SameSite жоқ, шыққаннан кейін де жарамды",
    "V09": "Құпия сөздер MD5-пен тұзсыз сақталады",
    "V10": "Қауіпсіздік тақырыптары (CSP, X-Frame-Options, nosniff) жоқ, сервер нұсқасы ашық",
    "V11": "Қате кезінде Traceback (ішкі құрылым) пайдаланушыға көрсетіледі",
    "V12": "/api/debug — SECRET_KEY және конфигурация ашық",
    "V13": "SSRF: /api/avatar?url= кез келген адресті (ішкі сервистерді де) ашады",
    "V14": "Рөл cookie-де қолтаңбасыз сақталады (role=admin → әкімші беті)",
    "V15": "Теріс сомамен аударым (бизнес-логика): ақша «ұрлауға» болады",
    "V16": "Қауіпсіздік оқиғалары (сәтсіз кірулер) журналға жазылмайды",
    "V17": "Ескі осал кітапханалар (requirements_v1.txt)",
}


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def pbkdf2(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120_000).hex()


USERS = [("+77011111111", "Арай", "Aray2026", 150_000), ("+77022222222", "Ерлан", "Erlan2026", 50_000),
         ("+77033333333", "Дана", "qwerty", 20_000)]


class SecureDemoServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, v1=False):
        super().__init__(addr, Handler)
        self.v1 = v1
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        db.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY, phone TEXT UNIQUE, name TEXT, pass_hash TEXT, salt TEXT,
                               balance INTEGER, role TEXT);
            CREATE TABLE tx(id INTEGER PRIMARY KEY, from_id INTEGER, to_id INTEGER, amount INTEGER, created TEXT);
            CREATE TABLE comments(id INTEGER PRIMARY KEY, user_id INTEGER, text TEXT);
            CREATE TABLE services(id INTEGER PRIMARY KEY, name TEXT);""")
        for i, (ph, name, pw, bal) in enumerate(USERS, 1):
            salt = secrets.token_hex(16)
            h = md5(pw) if self.v1 else pbkdf2(pw, salt)
            db.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?)", (i, ph, name, h, "" if self.v1 else salt, bal, "user"))
        for i, n in enumerate(["Мобильді байланыс", "Коммуналдық төлемдер", "Интернет", "Банк аударымы",
                               "Kaspi Gold", "Айыппұлдар"], 1):
            db.execute("INSERT INTO services VALUES(?,?)", (i, n))
        db.execute("INSERT INTO tx VALUES(1,2,3,5000,'2026-12-01 12:30')")
        db.commit()
        self.db = db
        self.sessions = {}          # sid -> {"uid", "exp", "csrf"}
        self.fails = {}             # phone -> [count, locked_until]
        self.log_path = os.path.join(HERE, f"security_{'v1' if self.v1 else 'v2'}.log")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    @property
    def v1(self):
        return self.server.v1

    @property
    def db(self):
        return self.server.db

    # ---------- жауап ----------
    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None, cookies=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if not self.v1:     # V10 түзетілді: қауіпсіздік тақырыптары
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(data)

    def version_string(self):
        return "BaseHTTP/0.6 Python/" + sys.version.split()[0] if self.v1 else "KaspiDemo"

    def redirect(self, to, cookies=()):
        self.send(303, "", headers={"Location": quote(to, safe="/?=&+:%")}, cookies=cookies)

    def esc(self, s):
        return str(s) if self.v1 else html.escape(str(s))

    def page(self, title, body):
        return (f"<!DOCTYPE html><html lang='kk'><head><meta charset='utf-8'><title>{title} — Kaspi Demo Secure</title>"
                "<style>body{font-family:Segoe UI,Arial;margin:0;background:#f3f4f6}header{background:#b91c1c;color:#fff;"
                "padding:12px 20px}main{max-width:820px;margin:16px auto;background:#fff;padding:18px;border-radius:8px}"
                "input{padding:6px;margin:4px 0}table{border-collapse:collapse}td,th{border-bottom:1px solid #ddd;padding:4px 8px}"
                ".note{background:#fef3c7;padding:6px 20px;font-size:13px}</style></head><body>"
                f"<header><b>Kaspi Demo Secure</b> · v{'1 (осал)' if self.v1 else '2 (қорғалған)'}</header>"
                "<div class='note'>Оқу моделі: нақты Kaspi емес. Тест: +77011111111 / Aray2026</div>"
                f"<main>{body}</main></body></html>")

    # ---------- сессия ----------
    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def current(self):
        sid = self.cookies().get("session")
        s = self.server.sessions.get(sid)
        if not s:
            return None, None
        if not self.v1 and s["exp"] < time.time():
            self.server.sessions.pop(sid, None)
            return None, None
        u = self.db.execute("SELECT id,phone,name,balance,role FROM users WHERE id=?", (s["uid"],)).fetchone()
        return u, s

    def security_log(self, event, **kw):
        if self.v1:              # V16: v1 ештеңе жазбайды
            return
        with open(self.server.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, "ip": self.client_address[0], **kw},
                               ensure_ascii=False) + "\n")

    # ---------- маршрут ----------
    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8") if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def route(self, m):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        try:
            with self.server.lock:
                fn = getattr(self, f"{m.lower()}_{url.path.strip('/').replace('/', '_') or 'root'}", None)
                if fn is None:
                    return self.send(404, self.page("404", "<h2>Бет табылмады</h2>"))
                fn(q)
        except Exception:     # noqa: BLE001
            if self.v1:          # V11: ішкі құрылым ашылады
                self.send(500, "<pre>Internal Server Error\n" + traceback.format_exc() + "</pre>")
            else:
                self.security_log("server_error", path=url.path)
                self.send(500, self.page("Қате", "<h2>Қате орын алды</h2><p>Кейінірек қайталаңыз.</p>"))

    # ---------- беттер ----------
    def get_root(self, q):
        u, _ = self.current()
        self.redirect("/dashboard" if u else "/login")

    def get_login(self, q):
        msg = self.esc(q.get("msg", ""))
        self.send(200, self.page("Кіру", f"<h2>Кіру</h2><p style='color:#b91c1c'>{msg}</p>"
                                 "<form method='post' action='/login'><label>Телефон <input name='phone' value='+77011111111'></label><br>"
                                 "<label>Құпия сөз <input name='password' type='password'></label><br><button>Кіру</button></form>"))

    def post_login(self, q):
        f = self.form()
        phone, pw = f.get("phone", ""), f.get("password", "")
        if self.v1:
            # V01: SQL Injection — енгізу тікелей SQL-ға қосылады
            sql = f"SELECT id FROM users WHERE phone='{phone}' AND pass_hash='{md5(pw)}'"
            row = self.db.execute(sql).fetchone()
        else:
            st = self.server.fails.get(phone, [0, 0])
            if st[1] > time.time():
                self.security_log("login_locked", phone=phone)
                return self.send(429, self.page("Бұғатталды", "<h2>Тым көп сәтсіз әрекет</h2><p>60 секундтан кейін қайталаңыз.</p>"))
            r = self.db.execute("SELECT id,pass_hash,salt FROM users WHERE phone=?", (phone,)).fetchone()
            row = (r[0],) if r and secrets.compare_digest(pbkdf2(pw, r[2]), r[1]) else None
            if not row:
                st[0] += 1
                if st[0] >= MAX_FAILS:
                    st[1] = time.time() + LOCK_SEC
                    st[0] = 0
                self.server.fails[phone] = st
                self.security_log("login_failed", phone=phone)
        if not row:
            return self.redirect("/login?msg=Телефон+немесе+құпия+сөз+қате")
        uid = row[0]
        if self.v1:
            sid = md5(str(uid))                      # V08: болжанатын, әр кіргенде бірдей
            ck = [f"session={sid}; Path=/", "role=user; Path=/"]
        else:
            self.server.fails.pop(phone, None)
            sid = secrets.token_urlsafe(32)          # әр кіргенде жаңа ID (session fixation-нан қорғау)
            ck = [f"session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"]
            self.security_log("login_ok", phone=phone)
        self.server.sessions[sid] = {"uid": uid, "exp": time.time() + SESSION_TTL, "csrf": secrets.token_urlsafe(16)}
        self.redirect("/dashboard", ck)

    def get_logout(self, q):
        sid = self.cookies().get("session")
        if not self.v1:
            self.server.sessions.pop(sid, None)       # v1-де сессия серверде қала береді (V08)
        self.redirect("/login", ["session=; Path=/; Max-Age=0"])

    def get_dashboard(self, q):
        u, s = self.current()
        if not u:
            return self.redirect("/login")
        uid, phone, name, bal, role = u
        coms = self.db.execute("SELECT u.name,c.text FROM comments c JOIN users u ON u.id=c.user_id ORDER BY c.id DESC LIMIT 10").fetchall()
        com_html = "".join(f"<li><b>{self.esc(n)}:</b> {self.esc(t)}</li>" for n, t in coms)   # V04
        csrf = "" if self.v1 else f"<input type='hidden' name='csrf_token' value='{s['csrf']}'>"
        msg = self.esc(q.get("msg", ""))
        self.send(200, self.page("Кабинет", f"""
<h2>Сәлем, {self.esc(name)}</h2><p>Kaspi Gold балансы: <b id='balance'>{bal:,} ₸</b></p><p id='msg'>{msg}</p>
<h3>Аударым</h3><form method='post' action='/transfer'>{csrf}
<input name='to_phone' value='+77022222222'> <input name='amount' value='1000'> <button>Аудару</button></form>
<p><a href='/statement?id={uid}'>Менің үзінді көшірмем</a> · <a href='/search?q='>Қызмет іздеу</a> · <a href='/logout'>Шығу</a></p>
<h3>Пікірлер</h3><form method='post' action='/comment'>{csrf}<input name='text' size='50'> <button>Жіберу</button></form>
<ul id='comments'>{com_html}</ul>"""))

    def post_transfer(self, q):
        u, s = self.current()
        if not u:
            return self.send(401, self.page("401", "Кіру қажет"))
        f = self.form()
        if not self.v1 and not secrets.compare_digest(f.get("csrf_token", ""), s["csrf"]):
            self.security_log("csrf_blocked", uid=u[0])
            return self.send(403, self.page("403", "<h2>CSRF-токен жарамсыз</h2>"))
        try:
            amount = int(f.get("amount", "0"))
        except ValueError:
            return self.redirect("/dashboard?msg=Сома+бүтін+сан+болуы+керек")
        to = self.db.execute("SELECT id FROM users WHERE phone=?", (f.get("to_phone", ""),)).fetchone()
        if not to or to[0] == u[0]:
            return self.redirect("/dashboard?msg=Алушы+табылмады")
        if not self.v1 and not MIN_AMOUNT <= amount <= MAX_AMOUNT:          # V15 түзетілді
            return self.redirect("/dashboard?msg=Сома+100+–+1+000+000+₸")
        if amount > u[3]:
            return self.redirect("/dashboard?msg=Қаражат+жеткіліксіз")
        self.db.execute("UPDATE users SET balance=balance-? WHERE id=?", (amount, u[0]))
        self.db.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, to[0]))
        self.db.execute("INSERT INTO tx(from_id,to_id,amount,created) VALUES(?,?,?,?)",
                        (u[0], to[0], amount, time.strftime("%Y-%m-%d %H:%M")))
        self.db.commit()
        self.redirect(f"/dashboard?msg=Аударым+орындалды:+{amount}+₸")

    def post_comment(self, q):
        u, s = self.current()
        if not u:
            return self.send(401, self.page("401", "Кіру қажет"))
        f = self.form()
        if not self.v1 and not secrets.compare_digest(f.get("csrf_token", ""), s["csrf"]):
            return self.send(403, self.page("403", "CSRF-токен жарамсыз"))
        self.db.execute("INSERT INTO comments(user_id,text) VALUES(?,?)", (u[0], f.get("text", "")[:300]))
        self.db.commit()
        self.redirect("/dashboard")

    def get_statement(self, q):
        u, _ = self.current()
        if not u:
            return self.redirect("/login")
        if self.v1:
            acc = int(q.get("id"))                     # V11: id=abc → Traceback
        else:
            if not q.get("id", "").isdigit():
                return self.send(400, self.page("400", "Қате параметр"))
            acc = int(q["id"])
            if acc != u[0]:                            # V06 түзетілді: тек өз шоты
                self.security_log("idor_blocked", uid=u[0], target=acc)
                return self.send(403, self.page("403", "<h2>Рұқсат жоқ</h2>"))
        owner = self.db.execute("SELECT name,phone,balance FROM users WHERE id=?", (acc,)).fetchone()
        if not owner:
            return self.send(404, self.page("404", "Шот табылмады"))
        rows = self.db.execute("SELECT id,from_id,to_id,amount,created FROM tx WHERE from_id=? OR to_id=?", (acc, acc)).fetchall()
        tr = "".join(f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td><td>{r[4]}</td></tr>" for r in rows)
        self.send(200, self.page("Үзінді", f"<h2>Үзінді көшірме: <span id='owner'>{self.esc(owner[0])}</span> ({owner[1]})</h2>"
                                 f"<p>Баланс: <b>{owner[2]:,} ₸</b></p><table><tr><th>ID</th><th>Кімнен</th><th>Кімге</th>"
                                 f"<th>Сома</th><th>Уақыты</th></tr>{tr}</table>"))

    def get_search(self, q):
        term = q.get("q", "")
        if self.v1:                                    # V02: SQL Injection (UNION)
            rows = self.db.execute(f"SELECT id,name FROM services WHERE name LIKE '%{term}%'").fetchall()
        else:
            rows = self.db.execute("SELECT id,name FROM services WHERE lower(name) LIKE lower(?)", (f"%{term}%",)).fetchall()
        items = "".join(f"<li>{self.esc(r[1])}</li>" for r in rows)
        self.send(200, self.page("Іздеу", f"<h2>Іздеу</h2><form><input name='q' value='{self.esc(term) if not self.v1 else term}'>"
                                 f"<button>Іздеу</button></form><p>Сұраныс: <span id='term'>{self.esc(term)}</span></p>"
                                 f"<ul id='results'>{items or '<li>Қызмет табылмады</li>'}</ul>"))   # V03

    def get_admin(self, q):
        u, _ = self.current()
        if not u:
            return self.redirect("/login")
        role = self.cookies().get("role") if self.v1 else u[4]       # V14: v1 cookie-ге сенеді
        if role != "admin":
            return self.send(403, self.page("403", "<h2>Тек әкімшіге</h2>"))
        rows = self.db.execute("SELECT id,phone,name,pass_hash,balance FROM users").fetchall()
        self.send(200, self.page("Әкімші", "<h2 id='admin'>Барлық клиенттер</h2><table>" +
                                 "".join(f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td><td>{r[4]}</td></tr>"
                                         for r in rows) + "</table>"))

    def get_api_debug(self, q):
        if not self.v1:
            return self.send(404, self.page("404", "<h2>Бет табылмады</h2>"))
        self.send(200, json.dumps({"debug": True, "SECRET_KEY": SECRET_KEY, "db": "sqlite :memory:",
                                   "sessions": len(self.server.sessions), "python": sys.version}, ensure_ascii=False),
                  "application/json")

    def get_api_avatar(self, q):
        url = q.get("url", "")
        if not self.v1 and not url.startswith(AVATAR_ALLOW):        # V13 түзетілді: allowlist
            return self.send(400, json.dumps({"error": "URL рұқсат етілмеген"}, ensure_ascii=False), "application/json")
        with urllib.request.urlopen(url, timeout=3) as r:            # V13: v1 — кез келген URL (SSRF)
            data = r.read(2000)
        self.send(200, data, r.headers.get("Content-Type", "application/octet-stream"))

    def post_api_reset(self, q):
        if self.client_address[0] != "127.0.0.1" and not os.environ.get("KASPI_ALLOW_RESET"):
            return self.send(403, "forbidden", "text/plain")
        self.server.reset()
        self.send(200, '{"status":"reset"}', "application/json")


def start_in_thread(port=0, v1=False):
    srv = SecureDemoServer(("127.0.0.1", port), v1=v1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def main():
    v1 = "--v1" in sys.argv
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else (8096 if v1 else 8095)
    host = sys.argv[sys.argv.index("--host") + 1] if "--host" in sys.argv else "127.0.0.1"   # Docker ішінде: 0.0.0.0
    srv = SecureDemoServer((host, port), v1=v1)
    print(f"Kaspi Demo Secure {'v1 — ӘДЕЙІ ОСАЛ нұсқа' if v1 else 'v2 — қорғалған нұсқа'}")
    print(f"Сайт: http://127.0.0.1:{port}/   (тек осы компьютерде)")
    print("Тоқтату: Ctrl+C")
    if "--open" in sys.argv:
        import webbrowser
        webbrowser.open(f"http://127.0.0.1:{port}/")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
