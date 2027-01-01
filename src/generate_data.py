"""
Générateur de données synthétiques - Projet 2 : chemins d'attaque réseau.

Produit 4 fichiers JSON dans ../data :
  assets.json, users.json, vulnerabilities.json, events.json

Reproductible (seed fixe). Usage :  python src/generate_data.py
"""
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

from faker import Faker

SEED = 42
random.seed(SEED)
Faker.seed(SEED)
fake = Faker("fr_FR")

OUT = Path(__file__).resolve().parent.parent / "data"
OUT.mkdir(exist_ok=True)

N_USERS, N_VULNS, N_EVENTS = 100, 120, 600

# --------------------------------------------------------------------------
# 1. Zones réseau et types d'équipements
# --------------------------------------------------------------------------
ZONES = {
    "dmz":     {"subnet": "10.0.1", "count": 30, "criticality": 2,
                "types": ["web_server", "proxy", "mail_server"]},
    "lan":     {"subnet": "10.0.2", "count": 80, "criticality": 1,
                "types": ["workstation", "laptop"]},
    "servers": {"subnet": "10.0.3", "count": 60, "criticality": 3,
                "types": ["app_server", "file_server"]},
    "admin":   {"subnet": "10.0.4", "count": 30, "criticality": 5,
                "types": ["domain_controller", "database_server"]},
}

ALLOWED_SERVICES = {
    "web_server": ["nginx", "apache", "tomcat", "iis", "openssh"],
    "proxy": ["nginx", "openssh", "vpn"],
    "mail_server": ["smtp", "openssh", "dns"],
    "workstation": ["rdp", "smb"],
    "laptop": ["rdp", "smb", "openssh"],
    "app_server": ["tomcat", "redis", "rabbitmq", "openssh", "iis"],
    "file_server": ["smb", "ftp", "openssh"],
    "domain_controller": ["ldap", "kerberos", "dns", "rdp", "smb"],
    "database_server": ["mysql", "postgresql", "mssql", "mongodb",
                        "elasticsearch", "openssh"],
}

OS_BY_TYPE = {
    "web_server": [("Ubuntu Server", "22.04"), ("Debian", "12"), ("Windows Server", "2019")],
    "proxy": [("Ubuntu Server", "22.04"), ("Debian", "12")],
    "mail_server": [("Ubuntu Server", "20.04"), ("RHEL", "9")],
    "workstation": [("Windows", "10"), ("Windows", "11"), ("Ubuntu Desktop", "22.04")],
    "laptop": [("Windows", "11"), ("macOS", "14"), ("Ubuntu Desktop", "22.04")],
    "app_server": [("Ubuntu Server", "22.04"), ("RHEL", "9"), ("Windows Server", "2022")],
    "file_server": [("Windows Server", "2019"), ("Windows Server", "2022"), ("Ubuntu Server", "20.04")],
    "domain_controller": [("Windows Server", "2019"), ("Windows Server", "2022")],
    "database_server": [("Ubuntu Server", "22.04"), ("RHEL", "9"), ("Windows Server", "2022")],
}

AGENTS = ["edr-agent", "backup-agent", "monitoring-agent", "av-agent", "patch-agent"]

# --------------------------------------------------------------------------
# 2. Catalogue de services (20 noms x 3 versions = 60 services)
# --------------------------------------------------------------------------
SERVICE_BASE = {
    "nginx": (80, ["1.18", "1.22", "1.24"]),
    "apache": (80, ["2.4.41", "2.4.52", "2.4.58"]),
    "tomcat": (8080, ["9.0", "10.0", "10.1"]),
    "iis": (443, ["8.5", "10.0", "10.1"]),
    "openssh": (22, ["7.6", "8.9", "9.3"]),
    "smtp": (25, ["postfix-3.4", "postfix-3.6", "exim-4.96"]),
    "dns": (53, ["bind-9.16", "bind-9.18", "dnsmasq-2.89"]),
    "vpn": (1194, ["openvpn-2.4", "openvpn-2.5", "openvpn-2.6"]),
    "rdp": (3389, ["10.0", "10.1", "11.0"]),
    "smb": (445, ["2.1", "3.0", "3.1.1"]),
    "redis": (6379, ["5.0", "6.2", "7.0"]),
    "rabbitmq": (5672, ["3.8", "3.11", "3.12"]),
    "ftp": (21, ["vsftpd-3.0", "proftpd-1.3", "pureftpd-1.0"]),
    "ldap": (389, ["openldap-2.4", "openldap-2.5", "ad-ldap-2019"]),
    "kerberos": (88, ["mit-1.18", "mit-1.20", "ad-krb-2019"]),
    "mysql": (3306, ["5.7", "8.0", "8.2"]),
    "postgresql": (5432, ["12", "14", "16"]),
    "mssql": (1433, ["2017", "2019", "2022"]),
    "mongodb": (27017, ["4.4", "6.0", "7.0"]),
    "elasticsearch": (9200, ["7.10", "7.17", "8.11"]),
}

SERVICES = []
for name, (port, versions) in SERVICE_BASE.items():
    for v in versions:
        SERVICES.append({"service_id": f"SVC-{len(SERVICES) + 1:03d}",
                         "name": name, "version": v, "port": port})


def services_for_type(asset_type):
    names = ALLOWED_SERVICES[asset_type]
    return [s for s in SERVICES if s["name"] in names]


# --------------------------------------------------------------------------
# 3. ASSETS
# --------------------------------------------------------------------------
def gen_assets():
    assets = []
    idx = 1
    for zone, cfg in ZONES.items():
        for i in range(cfg["count"]):
            if zone == "admin":
                atype = random.choices(cfg["types"], weights=[1, 4])[0]
            elif zone == "dmz":
                atype = random.choices(cfg["types"], weights=[5, 2, 3])[0]
            else:
                atype = random.choice(cfg["types"])
            os_name, os_ver = random.choice(OS_BY_TYPE[atype])
            asset = {
                "asset_id": f"AST-{idx:03d}",
                "hostname": f"{atype[:3]}-{zone}-{i + 1:02d}",
                "type": atype,
                "zone": zone,
                "subnet": f"{cfg['subnet']}.0/24",
                "ip": f"{cfg['subnet']}.{i + 10}",
                "os": {"name": os_name, "version": os_ver},
                "criticality": cfg["criticality"],
                "sensitive": zone == "admin",
                "services": random.sample(services_for_type(atype),
                                          k=min(random.randint(1, 3),
                                                len(services_for_type(atype)))),
                "agents": random.sample(AGENTS, k=random.randint(0, 3)),
                "connections": [],
            }
            # Attributs hétérogènes : présents seulement sur certains équipements
            if random.random() < 0.4:
                asset["hardware"] = {"cpu_cores": random.choice([2, 4, 8, 16]),
                                     "ram_gb": random.choice([8, 16, 32, 64])}
            if random.random() < 0.3:
                asset["virtualization"] = random.choice(["VMware", "Hyper-V", "KVM"])
            if random.random() < 0.2:
                asset["firewall"] = {"enabled": random.random() > 0.2,
                                     "rules_count": random.randint(5, 80)}
            if random.random() < 0.25:
                asset["owner_team"] = random.choice(["IT", "Finance", "RH", "R&D", "Ventes"])
            assets.append(asset)
            idx += 1

    # Chaque service du catalogue doit être utilisé au moins une fois
    used = {s["service_id"] for a in assets for s in a["services"]}
    for svc in SERVICES:
        if svc["service_id"] in used:
            continue
        candidates = [a for a in assets
                      if svc["name"] in ALLOWED_SERVICES[a["type"]]]
        random.choice(candidates)["services"].append(svc)
    return assets


# --------------------------------------------------------------------------
# 4. CONNEXIONS entre équipements (flux DMZ -> LAN -> Serveurs -> Admin)
# --------------------------------------------------------------------------
FLOW = {
    "dmz":     [("dmz", 1), ("lan", 3), ("servers", 3)],
    "lan":     [("lan", 3), ("servers", 5), ("dmz", 1)],
    "servers": [("servers", 4), ("admin", 4)],
    "admin":   [("admin", 4), ("servers", 1)],
}


def add_connection(src, dst, misconfigured=False):
    if src["asset_id"] == dst["asset_id"]:
        return False
    if any(c["target_asset_id"] == dst["asset_id"] for c in src["connections"]):
        return False
    svc = random.choice(dst["services"])
    src["connections"].append({
        "target_asset_id": dst["asset_id"],
        "port": svc["port"],
        "protocol": "udp" if svc["port"] == 53 else "tcp",
        "misconfigured": misconfigured,
    })
    return True


def gen_connections(assets):
    by_zone = {z: [a for a in assets if a["zone"] == z] for z in ZONES}
    for a in assets:
        zones, weights = zip(*FLOW[a["zone"]])
        target_count = random.randint(2, 4)
        tries = 0
        while len(a["connections"]) < target_count and tries < 30:
            tries += 1
            zone = random.choices(zones, weights=weights)[0]
            add_connection(a, random.choice(by_zone[zone]))

    # Raccourcis dus à de mauvaises configurations (chemins d'attaque cachés)
    added = 0
    while added < 10:
        src_zone = random.choice(["dmz", "lan"])
        dst_zone = "admin"
        if add_connection(random.choice(by_zone[src_zone]),
                          random.choice(by_zone[dst_zone]),
                          misconfigured=True):
            added += 1


# --------------------------------------------------------------------------
# 5. USERS
# --------------------------------------------------------------------------
PRIVILEGES = [
    ("PRIV-01", "read_own_files", 1), ("PRIV-02", "print", 1),
    ("PRIV-03", "vpn_access", 2), ("PRIV-04", "read_shared_files", 2),
    ("PRIV-05", "write_shared_files", 2), ("PRIV-06", "deploy_app", 3),
    ("PRIV-07", "ssh_login", 3), ("PRIV-08", "rdp_login", 3),
    ("PRIV-09", "read_logs", 3), ("PRIV-10", "db_read", 3),
    ("PRIV-11", "db_write", 4), ("PRIV-12", "db_admin", 5),
    ("PRIV-13", "restart_services", 4), ("PRIV-14", "install_software", 4),
    ("PRIV-15", "local_admin", 4), ("PRIV-16", "manage_users", 5),
    ("PRIV-17", "domain_admin", 5), ("PRIV-18", "backup_operator", 4),
    ("PRIV-19", "audit_logs", 3), ("PRIV-20", "firewall_admin", 5),
]
PRIV_BY_ID = {p[0]: {"privilege_id": p[0], "name": p[1], "level": p[2]} for p in PRIVILEGES}

ROLE_COUNTS = {"employee": 55, "developer": 15, "it_admin": 12,
               "dba": 6, "security_analyst": 6, "manager": 6}
ROLE_PRIVS = {
    "employee": ["PRIV-01", "PRIV-02", "PRIV-03", "PRIV-04"],
    "developer": ["PRIV-03", "PRIV-04", "PRIV-05", "PRIV-06", "PRIV-07"],
    "it_admin": ["PRIV-07", "PRIV-08", "PRIV-13", "PRIV-14", "PRIV-15",
                 "PRIV-16", "PRIV-17", "PRIV-18", "PRIV-20"],
    "dba": ["PRIV-07", "PRIV-10", "PRIV-11", "PRIV-12"],
    "security_analyst": ["PRIV-07", "PRIV-09", "PRIV-19"],
    "manager": ["PRIV-01", "PRIV-02", "PRIV-04", "PRIV-05"],
}
ROLE_ZONES = {
    "employee": ["lan", "servers"],
    "developer": ["dmz", "servers"],
    "it_admin": ["dmz", "lan", "servers", "admin"],
    "dba": ["servers", "admin"],
    "security_analyst": ["dmz", "lan", "servers", "admin"],
    "manager": ["lan", "servers"],
}


def gen_users(assets):
    users, roles = [], []
    for role, n in ROLE_COUNTS.items():
        roles += [role] * n
    random.shuffle(roles)

    used_names = set()
    for i, role in enumerate(roles, start=1):
        username = f"{fake.user_name()}{i}"
        while username in used_names:
            username += "x"
        used_names.add(username)

        pool = ROLE_PRIVS[role]
        privs = random.sample(pool, k=min(len(pool), random.randint(2, 3)))
        zones = ROLE_ZONES[role]
        candidates = [a for a in assets if a["zone"] in zones]
        targets = random.sample(candidates, k=random.randint(2, 3))
        access = [{"asset_id": t["asset_id"],
                   "protocol": "rdp" if t["os"]["name"].startswith("Windows") else "ssh"}
                  for t in targets]

        users.append({
            "user_id": f"USR-{i:03d}",
            "username": username,
            "full_name": fake.name(),
            "email": f"{username}@entreprise.local",
            "role": role,
            "department": random.choice(["IT", "Finance", "RH", "R&D", "Ventes", "Direction"]),
            "active": random.random() > 0.05,
            "privileges": [PRIV_BY_ID[p] for p in privs],
            "access": access,
        })
    return users


# --------------------------------------------------------------------------
# 6. VULNÉRABILITÉS (CVE synthétiques)
# --------------------------------------------------------------------------
VULN_KINDS = ["exécution de code à distance", "élévation de privilèges",
              "déni de service", "contournement d'authentification",
              "fuite d'informations"]


def severity(score):
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def gen_vulns():
    vulns, used_ids = [], set()
    for _ in range(N_VULNS):
        while True:
            cve_id = f"CVE-{random.randint(2019, 2025)}-{random.randint(1000, 49999)}"
            if cve_id not in used_ids:
                used_ids.add(cve_id)
                break
        affected = random.sample(SERVICES, k=random.choice([1, 1, 2, 2, 3]))
        score = round(random.uniform(2.0, 10.0), 1)
        kind = random.choice(VULN_KINDS)
        vulns.append({
            "cve_id": cve_id,
            "description": f"Vulnérabilité de type {kind} dans {affected[0]['name']} "
                           f"{affected[0]['version']} (donnée synthétique).",
            "cvss": score,
            "severity": severity(score),
            "affected_services": [s["service_id"] for s in affected],
            "exploit_available": random.random() < 0.35,
            "patch_available": random.random() < 0.7,
            "published": (datetime(2019, 1, 1) + timedelta(days=random.randint(0, 2500))).date().isoformat(),
        })
    return vulns


# --------------------------------------------------------------------------
# 7. EVENTS (journaux)
# --------------------------------------------------------------------------
def gen_events(assets, users):
    base = datetime(2026, 12, 1, 8, 0, 0)
    events = []

    def add(ts, etype, asset_id, user_id, source_ip, details):
        events.append({
            "event_id": f"EVT-{len(events) + 1:04d}",
            "timestamp": ts.isoformat(),
            "type": etype,
            "asset_id": asset_id,
            "user_id": user_id,
            "source_ip": source_ip,
            "details": details,
        })

    dmz_assets = [a for a in assets if a["zone"] == "dmz"]

    # Scénarios de brute force : 3 attaquants externes x 25 échecs (+1 succès pour le dernier)
    attackers = ["185.220.101.7", "45.155.205.33", "91.240.118.50"]
    for n, ip in enumerate(attackers):
        target = random.choice(dmz_assets)
        victim = random.choice(users)["user_id"]
        start = base + timedelta(days=random.randint(1, 20), minutes=random.randint(0, 600))
        for k in range(25):
            add(start + timedelta(seconds=k * random.randint(1, 3)), "login_failed",
                target["asset_id"], victim, ip, {"method": "ssh", "reason": "bad_password"})
        if n == len(attackers) - 1:
            add(start + timedelta(seconds=90), "login_success",
                target["asset_id"], victim, ip, {"method": "ssh"})

    # Événements aléatoires
    types = ["login_success", "login_failed", "ids_alert",
             "privilege_escalation", "file_access", "config_change"]
    weights = [35, 20, 12, 5, 20, 8]
    while len(events) < N_EVENTS:
        etype = random.choices(types, weights=weights)[0]
        asset = random.choice(assets)
        user = random.choice(users)["user_id"]
        ts = base + timedelta(days=random.randint(0, 29), seconds=random.randint(0, 86399))
        src = f"10.0.{random.randint(1, 4)}.{random.randint(10, 90)}"
        if etype in ("login_success", "login_failed"):
            d = {"method": random.choice(["ssh", "rdp", "web"])}
        elif etype == "ids_alert":
            d = {"signature": random.choice(["SQL injection", "Port scan", "Malware beacon",
                                             "Lateral movement", "Suspicious DNS"]),
                 "severity": random.choice(["low", "medium", "high"])}
            user = None
        elif etype == "privilege_escalation":
            d = {"from_level": random.randint(1, 3), "to_level": random.randint(4, 5)}
        elif etype == "file_access":
            d = {"path": random.choice(["/etc/shadow", "/var/log/auth.log",
                                        "C:\\Finance\\budget.xlsx", "/data/backup.tar"]),
                 "mode": random.choice(["read", "write"])}
        else:
            d = {"change": random.choice(["firewall_rule", "service_restart", "user_added"])}
        add(ts, etype, asset["asset_id"], user, src, d)

    events.sort(key=lambda e: e["timestamp"])
    for i, e in enumerate(events, start=1):
        e["event_id"] = f"EVT-{i:04d}"
    return events


# --------------------------------------------------------------------------
# 8. MAIN
# --------------------------------------------------------------------------
def dump(name, data):
    path = OUT / name
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"  {name:<22} {len(data):>5} documents")


def main():
    assets = gen_assets()
    gen_connections(assets)
    users = gen_users(assets)
    vulns = gen_vulns()
    events = gen_events(assets, users)

    print("Fichiers écrits dans", OUT)
    dump("assets.json", assets)
    dump("users.json", users)
    dump("vulnerabilities.json", vulns)
    dump("events.json", events)

    n_docs = len(assets) + len(users) + len(vulns) + len(events)
    n_services = len({s["service_id"] for a in assets for s in a["services"]})
    n_privs = len({p["privilege_id"] for u in users for p in u["privileges"]})
    n_nodes = len(assets) + len(users) + len(vulns) + n_services + n_privs
    r_conn = sum(len(a["connections"]) for a in assets)
    r_runs = sum(len(a["services"]) for a in assets)
    r_acc = sum(len(u["access"]) for u in users)
    r_priv = sum(len(u["privileges"]) for u in users)
    r_vuln = sum(len(v["affected_services"]) for v in vulns)

    print("\nRésumé")
    print(f"  Documents MongoDB : {n_docs}  (exigé >= 1000)")
    print(f"  Noeuds Neo4j      : {n_nodes}  (exigé >= 500)  "
          f"[Asset {len(assets)}, User {len(users)}, Vuln {len(vulns)}, "
          f"Service {n_services}, Privilege {n_privs}]")
    total_rel = r_conn + r_runs + r_acc + r_priv + r_vuln
    print(f"  Relations Neo4j   : {total_rel}  (exigé >= 1500)  "
          f"[CONNECTS_TO {r_conn}, RUNS {r_runs}, HAS_ACCESS {r_acc}, "
          f"HAS_PRIVILEGE {r_priv}, HAS_VULN {r_vuln}]")


if __name__ == "__main__":
    main()
