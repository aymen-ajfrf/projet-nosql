"""
Test du CRUD sur les deux bases (à lancer avant la soutenance).

Crée des fiches temporaires, vérifie MongoDB ET Neo4j, puis les supprime.
À la fin, les données doivent être identiques à l'état de départ.

Usage :  python src/test_crud.py
"""
import sys
from pathlib import Path

from neo4j import GraphDatabase
from pymongo import MongoClient

sys.path.append(str(Path(__file__).resolve().parent.parent / "dashboard"))
import crud  # noqa: E402

db = MongoClient("mongodb://127.0.0.1:27017", serverSelectionTimeoutMS=5000)["nosql_attack"]
driver = GraphDatabase.driver("bolt://127.0.0.1:7687", auth=("neo4j", "password12345"))
CVE = "CVE-2099-99999"


def graph(query, **params):
    return [r.data() for r in driver.execute_query(query, params).records]


def snapshot():
    docs = {c: list(db[c].find({}, {"_id": 0}).sort(k, 1)) for c, k in
            (("assets", "asset_id"), ("users", "user_id"), ("vulnerabilities", "cve_id"))}
    nodes = graph("MATCH (n) RETURN labels(n)[0] AS l, properties(n) AS p "
                  "ORDER BY l, coalesce(n.asset_id, n.user_id, n.cve_id, n.service_id, n.privilege_id)")
    rels = graph("MATCH (a)-[r]->(b) RETURN type(r) AS t, properties(r) AS p, "
                 "coalesce(a.asset_id, a.user_id, a.service_id) AS a, "
                 "coalesce(b.asset_id, b.cve_id, b.service_id, b.privilege_id) AS b ORDER BY t, a, b")
    return docs, nodes, rels


def check(label, ok):
    print(f"  {'OK    ' if ok else 'ÉCHEC '} {label}")
    if not ok:
        raise AssertionError(label)


def refused(label, action):
    before = snapshot()
    try:
        action()
    except crud.CrudError as exc:
        check(f"{label} -> {exc}", snapshot() == before)
        return
    check(f"{label} (aurait dû être refusé)", False)


def main():
    start = snapshot()
    asset_id = user_id = None
    services = crud.service_catalog(driver)
    svc = next(iter(services.values()))
    target = db.assets.find_one({"sensitive": True})["asset_id"]
    base = {"hostname": "tmp-test-01", "ip": "10.0.1.250", "zone": "dmz", "type": "web_server",
            "os": {"name": "Debian", "version": "12"}, "criticality": 2, "sensitive": False,
            "services": [svc], "connections": crud.build_connections(db, None, [], [target])}
    q_link = "MATCH (a:Asset {asset_id: $a})-[c:CONNECTS_TO]->(b:Asset {asset_id: $b}) RETURN c.misconfigured AS bad"
    try:
        print("Équipement")
        asset_id = crud.save_asset(db, driver, base)
        check(f"création {asset_id} dans MongoDB", db.assets.count_documents({"asset_id": asset_id}) == 1)
        check("connexion mal configurée dans Neo4j", graph(q_link, a=asset_id, b=target) == [{"bad": True}])
        crud.save_asset(db, driver, {**base, "hostname": "tmp-test-02", "connections": []}, asset_id)
        check("modification dans MongoDB", db.assets.find_one({"asset_id": asset_id})["hostname"] == "tmp-test-02")
        check("modification dans Neo4j", graph("MATCH (a:Asset {asset_id: $a}) RETURN a.hostname AS h",
                                               a=asset_id) == [{"h": "tmp-test-02"}])
        check("ancienne connexion retirée", graph(q_link, a=asset_id, b=target) == [])

        print("Utilisateur")
        priv = next(iter(crud.privilege_catalog(driver).values()))
        user = {"username": "tmp.test", "full_name": "Test Temporaire", "role": "dba",
                "department": "IT", "active": True, "privileges": [priv],
                "access": crud.build_access(db, [asset_id])}
        user_id = crud.save_user(db, driver, user)
        q_access = "MATCH (u:User {user_id: $u})-[:HAS_ACCESS]->(a) RETURN a.asset_id AS a"
        check(f"création {user_id} et accès dans Neo4j", graph(q_access, u=user_id) == [{"a": asset_id}])

        print("Vulnérabilité")
        vuln = {"cvss": 10.0, "description": "Test", "affected_services": [svc["service_id"]],
                "exploit_available": True, "patch_available": False}
        crud.save_vuln(db, driver, vuln, CVE, is_new=True)
        q_risk = "MATCH (a:Asset {asset_id: $a}) RETURN a.max_cvss AS m"
        check("le CVSS max de l'équipement passe à 10", graph(q_risk, a=asset_id) == [{"m": 10.0}])
        crud.save_vuln(db, driver, {**vuln, "cvss": 3.0}, CVE, is_new=False)
        check("sévérité recalculée", db.vulnerabilities.find_one({"cve_id": CVE})["severity"] == "low")

        print("Refus (aucune des deux bases ne doit changer)")
        refused("CVE en double", lambda: crud.save_vuln(db, driver, vuln, CVE, is_new=True))
        refused("identifiant en double", lambda: crud.save_user(db, driver, user))
        refused("adresse IP invalide", lambda: crud.save_asset(db, driver, {**base, "ip": "10.0.1.999"}))
        refused("zone hors $jsonSchema", lambda: crud.save_asset(
            db, driver, {**base, "hostname": "tmp-test-03", "ip": "10.0.1.251", "zone": "mars"}))

        print("Suppression")
        crud.delete_asset(db, driver, asset_id)
        check("accès utilisateur retiré en cascade", db.users.find_one({"user_id": user_id})["access"] == [])
        check("nœud retiré de Neo4j", graph(q_risk, a=asset_id) == [])
    finally:
        # Ne supprime que les fiches créées par ce test
        if asset_id:
            crud.delete_asset(db, driver, asset_id)
        if user_id:
            crud.delete_user(db, driver, user_id)
        crud.delete_vuln(db, driver, CVE)
    check("données identiques à l'état de départ", snapshot() == start)
    print("\nTout est bon.")


if __name__ == "__main__":
    main()
