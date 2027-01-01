"""
Synchronisation MongoDB -> Neo4j.

Lit les collections assets, users, vulnerabilities dans MongoDB et construit
le graphe dans Neo4j. Idempotent : toutes les écritures utilisent MERGE sur
les identifiants métier, donc relancer le script ne crée aucun doublon.

Usage :
  python src/sync_neo4j.py            # synchronisation (rejouable)
  python src/sync_neo4j.py --reset    # vide le graphe puis resynchronise
"""
import sys
import time

from neo4j import GraphDatabase
from pymongo import MongoClient

MONGO_URI = "mongodb://localhost:27017"
DB_NAME = "nosql_attack"
NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password12345")

# ------------------------------------------------------------------ contraintes
CONSTRAINTS = [
    "CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (n:Asset) REQUIRE n.asset_id IS UNIQUE",
    "CREATE CONSTRAINT user_id IF NOT EXISTS FOR (n:User) REQUIRE n.user_id IS UNIQUE",
    "CREATE CONSTRAINT service_id IF NOT EXISTS FOR (n:Service) REQUIRE n.service_id IS UNIQUE",
    "CREATE CONSTRAINT cve_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.cve_id IS UNIQUE",
    "CREATE CONSTRAINT privilege_id IF NOT EXISTS FOR (n:Privilege) REQUIRE n.privilege_id IS UNIQUE",
    # Index de recherche (non uniques) utilisés par les requêtes
    "CREATE INDEX asset_zone IF NOT EXISTS FOR (n:Asset) ON (n.zone)",
    "CREATE INDEX asset_sensitive IF NOT EXISTS FOR (n:Asset) ON (n.sensitive)",
    "CREATE INDEX vuln_cvss IF NOT EXISTS FOR (n:Vulnerability) ON (n.cvss)",
]

# ------------------------------------------------------------------ requêtes
Q_ASSETS = """
UNWIND $rows AS r
MERGE (a:Asset {asset_id: r.asset_id})
SET a.hostname = r.hostname, a.type = r.type, a.zone = r.zone,
    a.ip = r.ip, a.subnet = r.subnet,
    a.os_name = r.os_name, a.os_version = r.os_version,
    a.criticality = r.criticality, a.sensitive = r.sensitive
"""

Q_SERVICES = """
UNWIND $rows AS r
MERGE (a:Asset {asset_id: r.asset_id})
MERGE (s:Service {service_id: r.service_id})
SET s.name = r.name, s.version = r.version, s.port = r.port
MERGE (a)-[:RUNS]->(s)
"""

Q_CONNECTIONS = """
UNWIND $rows AS r
MATCH (src:Asset {asset_id: r.source})
MATCH (dst:Asset {asset_id: r.target})
MERGE (src)-[c:CONNECTS_TO]->(dst)
SET c.port = r.port, c.protocol = r.protocol, c.misconfigured = r.misconfigured
"""

Q_USERS = """
UNWIND $rows AS r
MERGE (u:User {user_id: r.user_id})
SET u.username = r.username, u.full_name = r.full_name, u.role = r.role,
    u.department = r.department, u.active = r.active
"""

Q_PRIVILEGES = """
UNWIND $rows AS r
MATCH (u:User {user_id: r.user_id})
MERGE (p:Privilege {privilege_id: r.privilege_id})
SET p.name = r.name, p.level = r.level
MERGE (u)-[:HAS_PRIVILEGE]->(p)
"""

Q_ACCESS = """
UNWIND $rows AS r
MATCH (u:User {user_id: r.user_id})
MATCH (a:Asset {asset_id: r.asset_id})
MERGE (u)-[h:HAS_ACCESS]->(a)
SET h.protocol = r.protocol
"""

Q_VULNS = """
UNWIND $rows AS r
MERGE (v:Vulnerability {cve_id: r.cve_id})
SET v.cvss = r.cvss, v.severity = r.severity,
    v.exploit_available = r.exploit_available,
    v.patch_available = r.patch_available,
    v.description = r.description
"""

Q_HAS_VULN = """
UNWIND $rows AS r
MATCH (s:Service {service_id: r.service_id})
MATCH (v:Vulnerability {cve_id: r.cve_id})
MERGE (s)-[:HAS_VULN]->(v)
"""

# Score de risque de chaque équipement = CVSS max de ses services.
# Sert de poids pour les chemins pondérés (Dijkstra) à l'étape des algorithmes.
Q_RISK = """
MATCH (a:Asset)
OPTIONAL MATCH (a)-[:RUNS]->(:Service)-[:HAS_VULN]->(v:Vulnerability)
WITH a, coalesce(max(v.cvss), 0.0) AS risk
SET a.max_cvss = risk
WITH a
MATCH ()-[c:CONNECTS_TO]->(a)
SET c.cost = round(10.0 - a.max_cvss + 0.5, 1)
"""


def batch(session, query, rows, size=500):
    for i in range(0, len(rows), size):
        session.run(query, rows=rows[i:i + size]).consume()
    return len(rows)


def main():
    reset = "--reset" in sys.argv
    t0 = time.time()

    mongo = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    mongo.admin.command("ping")
    db = mongo[DB_NAME]

    assets = list(db.assets.find({}, {"_id": 0}))
    users = list(db.users.find({}, {"_id": 0}))
    vulns = list(db.vulnerabilities.find({}, {"_id": 0}))
    print(f"Lu depuis MongoDB : {len(assets)} assets, {len(users)} users, "
          f"{len(vulns)} vulnérabilités")

    # Transformation documents -> lignes à plat pour UNWIND
    asset_rows = [{
        "asset_id": a["asset_id"], "hostname": a["hostname"], "type": a["type"],
        "zone": a["zone"], "ip": a["ip"], "subnet": a.get("subnet"),
        "os_name": a.get("os", {}).get("name"),
        "os_version": a.get("os", {}).get("version"),
        "criticality": a["criticality"], "sensitive": a["sensitive"],
    } for a in assets]
    service_rows = [{"asset_id": a["asset_id"], **s}
                    for a in assets for s in a["services"]]
    conn_rows = [{"source": a["asset_id"], "target": c["target_asset_id"],
                  "port": c["port"], "protocol": c["protocol"],
                  "misconfigured": c.get("misconfigured", False)}
                 for a in assets for c in a["connections"]]
    user_rows = [{k: u.get(k) for k in
                  ("user_id", "username", "full_name", "role", "department", "active")}
                 for u in users]
    priv_rows = [{"user_id": u["user_id"], **p}
                 for u in users for p in u["privileges"]]
    access_rows = [{"user_id": u["user_id"], **ac}
                   for u in users for ac in u["access"]]
    vuln_rows = [{k: v.get(k) for k in
                  ("cve_id", "cvss", "severity", "exploit_available",
                   "patch_available", "description")}
                 for v in vulns]
    hasvuln_rows = [{"cve_id": v["cve_id"], "service_id": sid}
                    for v in vulns for sid in v["affected_services"]]

    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    driver.verify_connectivity()

    with driver.session() as s:
        if reset:
            s.run("MATCH (n) DETACH DELETE n").consume()
            print("Graphe vidé (--reset)")

        for c in CONSTRAINTS:
            s.run(c).consume()
        print("Contraintes et index : OK")

        # Ordre important : les noeuds avant les relations qui les relient
        steps = [
            ("Asset", Q_ASSETS, asset_rows),
            ("Service + RUNS", Q_SERVICES, service_rows),
            ("CONNECTS_TO", Q_CONNECTIONS, conn_rows),
            ("User", Q_USERS, user_rows),
            ("Privilege + HAS_PRIVILEGE", Q_PRIVILEGES, priv_rows),
            ("HAS_ACCESS", Q_ACCESS, access_rows),
            ("Vulnerability", Q_VULNS, vuln_rows),
            ("HAS_VULN", Q_HAS_VULN, hasvuln_rows),
        ]
        for label, q, rows in steps:
            n = batch(s, q, rows)
            print(f"  {label:<28} {n:>5} lignes traitées")

        s.run(Q_RISK).consume()
        print("  Score de risque (max_cvss, cost) calculé")

        print("\nContenu du graphe :")
        total_n = 0
        for rec in s.run("MATCH (n) RETURN labels(n)[0] AS l, count(*) AS c ORDER BY l"):
            print(f"  :{rec['l']:<16} {rec['c']:>5}")
            total_n += rec["c"]
        total_r = 0
        for rec in s.run("MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS c ORDER BY t"):
            print(f"  [:{rec['t']:<15}] {rec['c']:>5}")
            total_r += rec["c"]
        print(f"\n  Total : {total_n} noeuds (exigé >= 500), "
              f"{total_r} relations (exigé >= 1500)")

    driver.close()
    print(f"\nSynchronisation terminée en {time.time() - t0:.1f} s")


if __name__ == "__main__":
    main()
