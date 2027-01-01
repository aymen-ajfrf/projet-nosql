"""
Mesures de performance avant / après index.

MongoDB : explain("executionStats") -> stage (COLLSCAN / IXSCAN),
          documents examinés, temps moyen sur 200 exécutions.
Neo4j   : PROFILE -> opérateur de départ (NodeByLabelScan / NodeIndexSeek),
          db hits, temps moyen sur 200 exécutions.

Rejouable : les index testés sont supprimés au début puis recréés.
Les résultats sont aussi écrits dans perf_results.md (pour le rapport).

Usage :  python src/performance.py
"""
import time
from pathlib import Path

from neo4j import GraphDatabase
from pymongo import MongoClient, ASCENDING

RUNS = 200
OUT = Path(__file__).resolve().parent.parent / "perf_results.md"

mdb = MongoClient("mongodb://localhost:27017", serverSelectionTimeoutMS=5000)["nosql_attack"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "password12345"))

lines = ["# Mesures de performance (avant / après index)", ""]


def log(s=""):
    print(s)
    lines.append(s)


# ================================================================== MongoDB
def stages(plan):
    """Liste des stages d'un plan d'exécution (structure imbriquée)."""
    found = []
    if isinstance(plan, dict):
        if "stage" in plan:
            found.append(plan["stage"])
        for v in plan.values():
            found += stages(v)
    elif isinstance(plan, list):
        for v in plan:
            found += stages(v)
    return found


def mongo_measure(coll, flt):
    exp = mdb.command({"explain": {"find": coll, "filter": flt},
                       "verbosity": "executionStats"})
    st = exp["executionStats"]
    t0 = time.perf_counter()
    for _ in range(RUNS):
        list(mdb[coll].find(flt))
    avg_ms = (time.perf_counter() - t0) * 1000 / RUNS
    plan = stages(exp["queryPlanner"]["winningPlan"])
    return {"stage": "IXSCAN" if "IXSCAN" in plan else "COLLSCAN",
            "returned": st["nReturned"],
            "docs": st["totalDocsExamined"],
            "keys": st["totalKeysExamined"],
            "ms": avg_ms}


MONGO_CASES = [
    ("M1 - Échecs de connexion d'une IP (brute force)", "events",
     {"type": "login_failed", "source_ip": "185.220.101.7"},
     [("source_ip", ASCENDING), ("type", ASCENDING)], "idx_ip_type"),
    ("M2 - Équipements DMZ exposant OpenSSH (champ imbriqué, index multikey)", "assets",
     {"services.name": "openssh", "zone": "dmz"},
     [("services.name", ASCENDING), ("zone", ASCENDING)], "idx_service_zone"),
]


def run_mongo():
    log("## MongoDB : explain(\"executionStats\")")
    log("")
    log("| Requête | Index | Stage | Résultats | Docs examinés | Clés examinées | Temps moyen (ms) |")
    log("|---|---|---|---|---|---|---|")
    for title, coll, flt, keys, name in MONGO_CASES:
        if name in mdb[coll].index_information():
            mdb[coll].drop_index(name)
        before = mongo_measure(coll, flt)
        mdb[coll].create_index(keys, name=name)
        after = mongo_measure(coll, flt)
        for label, r in (("sans", before), (f"`{name}`", after)):
            log(f"| {title} | {label} | {r['stage']} | {r['returned']} | {r['docs']} "
                f"| {r['keys']} | {r['ms']:.3f} |")
    log("")


# ================================================================== Neo4j
def total_hits(op):
    return op.get("dbHits", 0) + sum(total_hits(c) for c in op.get("children", []))


def leaf_ops(op):
    if not op.get("children"):
        return [op["operatorType"].split("@")[0]]
    return [x for c in op["children"] for x in leaf_ops(c)]


def neo_measure(session, query, params):
    summary = session.run("PROFILE " + query, **params).consume()
    prof = summary.profile
    t0 = time.perf_counter()
    for _ in range(RUNS):
        session.run(query, **params).consume()
    avg_ms = (time.perf_counter() - t0) * 1000 / RUNS
    return {"op": ", ".join(leaf_ops(prof)), "hits": total_hits(prof), "ms": avg_ms}


NEO_CASES = [
    ("N1 - Recherche d'un équipement par nom d'hôte",
     "MATCH (a:Asset {hostname: $h}) RETURN a.asset_id",
     {"h": "dat-admin-05"},
     "CREATE INDEX perf_asset_hostname IF NOT EXISTS FOR (n:Asset) ON (n.hostname)",
     "perf_asset_hostname"),
    ("N2 - Accès d'un utilisateur par username",
     "MATCH (u:User {username: $u})-[:HAS_ACCESS]->(a:Asset) RETURN a.hostname",
     None,
     "CREATE INDEX perf_user_username IF NOT EXISTS FOR (n:User) ON (n.username)",
     "perf_user_username"),
]


def run_neo4j():
    log("## Neo4j : PROFILE")
    log("")
    log("| Requête | Index | Opérateur de départ | db hits | Temps moyen (ms) |")
    log("|---|---|---|---|---|")
    with driver.session() as s:
        username = s.run("MATCH (u:User) WITH u ORDER BY u.user_id LIMIT 1 "
                         "RETURN u.username AS name").single()["name"]
        for title, query, params, create, name in NEO_CASES:
            params = params or {"u": username}
            s.run(f"DROP INDEX {name} IF EXISTS").consume()
            before = neo_measure(s, query, params)
            s.run(create).consume()
            s.run("CALL db.awaitIndexes(60)").consume()
            after = neo_measure(s, query, params)
            for label, r in (("sans", before), (f"`{name}`", after)):
                log(f"| {title} | {label} | {r['op']} | {r['hits']} | {r['ms']:.3f} |")
    log("")


def main():
    mdb.client.admin.command("ping")
    driver.verify_connectivity()
    log(f"Chaque temps est une moyenne sur {RUNS} exécutions.")
    log("")
    run_mongo()
    run_neo4j()
    log("Lecture : avec index, MongoDB passe d'un parcours complet (COLLSCAN) à un parcours")
    log("d'index (IXSCAN) et n'examine plus que les documents utiles ; Neo4j remplace le")
    log("parcours de tous les noeuds du label (NodeByLabelScan) par une recherche dans")
    log("l'index (NodeIndexSeek), ce qui réduit fortement les db hits. Sur un petit volume")
    log("les temps restent proches ; l'écart grandit avec le nombre de documents/noeuds.")
    driver.close()
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nRésultats enregistrés dans {OUT.name}")


if __name__ == "__main__":
    main()
