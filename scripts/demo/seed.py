"""Invented data for the demo machine (scripts/demo/run.sh): stacks, accounts, mail, one day of measurements."""
import json, math, pathlib, random, sqlite3, subprocess, time, urllib.request

random.seed(7)
STACKS = pathlib.Path("/opt/hub/stacks")


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout.strip()


def http(url, body=None, method=None, **headers):
    req = urllib.request.Request(url, None if body is None else json.dumps(body).encode(), method=method,
                                 headers={"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = r.read()
    return json.loads(data) if data else None


# --- Stacks: (name, title, description, protected, second container, open to everyone)
SITES = [
    ("blog", "Blog", "News from the workshop", False, None, True),
    ("wiki", "Wiki", "Team notes and how-tos", True, "db", True),
    ("photos", "Photos", "Shared albums", True, "cache", True),
    ("recipes", "Recipes", "The family cookbook", True, None, False),
    ("tickets", "Tickets", "Support requests", True, "queue", False),
    ("status", "Status page", "Public state of the services", False, None, True),
]
for name, _, _, protected, second, _ in SITES:
    d = STACKS / name
    d.mkdir(parents=True, exist_ok=True)
    y = f"""services:
  {name}:
    image: nginx:1.29-alpine
    container_name: {name}
    restart: unless-stopped
    networks: [proxy]
    labels:
      - traefik.enable=true
      - traefik.http.routers.{name}.rule=Host(`{name}.example.com`)
"""
    if protected:
        y += f"      - traefik.http.routers.{name}.middlewares=sso@docker\n"
    y += f"      - traefik.http.services.{name}.loadbalancer.server.port=80\n"
    if second:
        y += f"""
  {second}:
    image: redis:8-alpine
    container_name: {name}-{second}
    restart: unless-stopped
    networks: [proxy]
"""
    y += f"\nnetworks:\n  proxy:\n    external: true\n\nx-dockge:\n  urls:\n    - https://{name}.example.com\n"
    (d / "compose.yaml").write_text(y)
    (d / ".env").write_text("TZ=Europe/Paris\n")
    sh("docker", "compose", "up", "-d", cwd=d)

# --- Accounts and services, through the admin API
token = sh("docker", "exec", "hub", "/hub", "idp", "api-token", "create", "demo")
API = "http://127.0.0.1:9091/api/v1"
api = lambda path, body=None, method=None: http(API + path, body, method, Authorization=f"Bearer {token}")
for name, title, about, protected, _, everyone in SITES:
    api("/apps", {"slug": name, "name": title, "description": about, "launch_url": f"https://{name}.example.com",
                  "open_to_all": everyone, "forward": [{"host": f"{name}.example.com", "path_prefix": "/"}] if protected else []})
PEOPLE = [("alex", "Alex Martin", ["admins"]), ("sam", "Sam Rivera", ["app:recipes", "app:tickets"]),
          ("robin", "Robin Chen", ["app:tickets"]), ("noor", "Noor Haddad", ["app:recipes"]), ("kim", "Kim Larsen", [])]
ids = {}
for user, name, groups in PEOPLE:
    subprocess.run(["docker", "exec", "-i", "hub", "/hub", "idp", "user", "create", user, "--name", name, "--password-stdin"],
                   input="correct-horse-battery\n", text=True, check=True, capture_output=True)
    for g in groups:
        sh("docker", "exec", "hub", "/hub", "idp", "grant", user, g)
for u in api("/users"):
    ids[u["username"]] = u["id"]

# --- Mail
mail = lambda *a: sh("docker", "exec", "mail", "/hub", "mail", *a)
mail("domain", "add", "example.com")
for user, name, _ in PEOPLE:
    mail("account", "create", f"{user}@example.com", "--name", name)
    api(f"/users/{ids[user]}/mailbox", {"mailbox": f"{user}@example.com"}, "PUT")
secret = next(l.split("=", 1)[1] for l in (STACKS / "hub/.env").read_text().splitlines() if l.startswith("MAIL_API_SECRET="))
ip = sh("docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \"proxy\").IPAddress}}", "mail")
head = {"Authorization": f"Bearer {secret}", "X_Hub_User": "alex@example.com", "Accept_Language": "en"}
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]
account = next(iter(http(f"http://{ip}:8081/jmap/session", **head)["accounts"]))
jmap = lambda name, args: http(f"http://{ip}:8081/jmap/", {"using": USING, "methodCalls": [[name, {"accountId": account, **args}, "0"]]}, **head)["methodResponses"][0][1]
inbox = next(b["id"] for b in jmap("Mailbox/get", {"ids": None})["list"] if b["role"] == "inbox")
now = int(time.time())
iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
MESSAGES = [  # hours ago, from, address, subject, text, flags
    (74, "Noor Haddad", "noor@example.com", "Lemon tart, final version", "Less sugar, ten more minutes in the oven. It is on the recipes site.", ["$seen"]),
    (51, "Kim Larsen", "kim@example.com", "Keys of the workshop", "I left them at the front desk.\n\nKim", ["$seen"]),
    (30, "Status page", "status@example.com", "Weekly summary: everything was up", "Six services checked, no incident this week.", ["$seen"]),
    (26, "Robin Chen", "robin@example.com", "Invoice for October", "Hello Alex,\n\nthe invoice is in the shared folder. Could you check the second line before I send it?\n\nRobin", ["$seen", "$flagged"]),
    (8, "Lee Novak", "lee@example.org", "Question about the opening hours", "Good morning,\n\nare you open on the first Saturday of January?\n\nBest regards,\nLee Novak", ["$seen"]),
    (3, "Sam Rivera", "sam@example.com", "Photos of the open day", "Hi Alex,\n\nI sorted the pictures of the open day, they are in a new album on the photos site.\n\nCould you pick five of them for the blog? The ones with the kites are my favourites, but the light is better in the last series.\n\nSee you on Monday,\nSam", []),
    (1, "Robin Chen", "robin@example.com", "New shelves for the back room", "The shelves arrive on Thursday morning. Who can be there at nine?", []),
]
create = {f"m{i}": {
    "mailboxIds": {inbox: True}, "keywords": {k: True for k in flags}, "receivedAt": iso(now - int(h * 3600)), "sentAt": iso(now - int(h * 3600)),
    "from": [{"name": who, "email": address}], "to": [{"name": "Alex Martin", "email": "alex@example.com"}], "subject": subject,
    "textBody": [{"partId": "t", "type": "text/plain"}], "bodyValues": {"t": {"value": text}}}
    for i, (h, who, address, subject, text, flags) in enumerate(MESSAGES)}
done = jmap("Email/set", {"create": create})
assert not done.get("notCreated"), done["notCreated"]

# --- Monitoring: one invented day, on a machine with 8 GiB of memory
sh("systemctl", "stop", "hub-agent")
db = sqlite3.connect("/var/lib/hub-agent/metrics.db")
db.execute("DELETE FROM host_raw"), db.execute("DELETE FROM ctr_raw")
GiB, end = 2**30, now // 20 * 20
names = sh("docker", "ps", "--format", "{{.Names}}").split()
base = {n: random.uniform(4, 60) * 2**20 for n in names}
for ts in range(end - 86400, end + 1, 20):
    day = math.sin((ts - end) / 86400 * 2 * math.pi - 1) * 0.5 + 0.5
    burst = 38 * math.exp(-(((ts - end + 30000) / 1500) ** 2)) + 22 * math.exp(-(((ts - end + 9000) / 900) ** 2))
    cpu = 4 + 9 * day + burst + random.uniform(-1.5, 2.5)
    db.execute("INSERT INTO host_raw VALUES (%s)" % ",".join("?" * 13), (
        ts, cpu, cpu / 14, (2.1 + 0.5 * day + burst / 60) * GiB, 8 * GiB, 0, 2 * GiB, (41 + (ts - end) / 86400) * GiB, 160 * GiB,
        random.uniform(0, 9e4), (2e5 + burst * 6e4) * random.uniform(0.6, 1.4), (6e4 + 4e5 * day) * random.uniform(0.7, 1.3), (1.5e5 + 1.6e6 * day) * random.uniform(0.7, 1.3)))
    if ts % 60 == 0:
        for n in names:
            db.execute("INSERT INTO ctr_raw VALUES (?,?,?,?,?,?,?)", (ts, n, random.uniform(0, 1.5), base[n] * (1 + 0.1 * day), 8 * GiB, 900 * day, 2500 * day))
db.commit()
sh("systemctl", "start", "hub-agent")

sh("git", "-C", "/opt/hub", "add", "-A")
sh("git", "-C", "/opt/hub", "-c", "user.name=demo", "-c", "user.email=demo@example.com", "commit", "-qm", "Demo")
print("demo data in place")
