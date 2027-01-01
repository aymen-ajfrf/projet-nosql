"""
Requêtes MongoDB du projet (8 requêtes, dont 4 pipelines d'agrégation).

Chaque requête est documentée : objectif métier, opérateurs utilisés.
Usage :  python mongo/queries_mongo.py          (toutes les requêtes)
         python mongo/queries_mongo.py 6        (seulement la requête 6)
"""
import sys

from pymongo import MongoClient

db = MongoClient("mongodb://localhost:27017", serverSelectionTimeoutMS=5000)["nosql_attack"]


def show(rows, limit=10):
    rows = list(rows)
    for r in rows[:limit]:
        print("   ", r)
    if len(rows) > limit:
        print(f"    ... ({len(rows)} résultats au total)")
    print(f"    -> {len(rows)} résultat(s)")


# ============================================================== REQUÊTES find
def q1():
    """R1 - Ressources sensibles de la zone admin (cibles des attaques).
    Opérateurs : filtre simple, projection, tri."""
    return db.assets.find(
        {"sensitive": True, "zone": "admin"},
        {"_id": 0, "asset_id": 1, "hostname": 1, "type": 1, "ip": 1},
    ).sort("asset_id", 1)


def q2():
    """R2 - Vulnérabilités critiques exploitables et sans correctif.
    Opérateurs : $gte, combinaison de critères, tri décroissant."""
    return db.vulnerabilities.find(
        {"cvss": {"$gte": 9.0}, "exploit_available": True, "patch_available": False},
        {"_id": 0, "cve_id": 1, "cvss": 1, "affected_services": 1},
    ).sort("cvss", -1)


def q3():
    """R3 - Équipements exposant une version obsolète d'OpenSSH (7.6).
    Opérateur : $elemMatch sur le tableau imbriqué services."""
    return db.assets.find(
        {"services": {"$elemMatch": {"name": "openssh", "version": "7.6"}}},
        {"_id": 0, "asset_id": 1, "hostname": 1, "zone": 1},
    )


def q4():
    """R4 - Équipements exposés (DMZ ou admin) SANS agent EDR.
    Opérateurs : $in, $ne sur un tableau (schéma hétérogène : le champ
    agents peut être vide)."""
    return db.assets.find(
        {"zone": {"$in": ["dmz", "admin"]}, "agents": {"$ne": "edr-agent"}},
        {"_id": 0, "asset_id": 1, "hostname": 1, "zone": 1, "agents": 1},
    )


# ============================================================== PIPELINES
def q5():
    """R5 (pipeline) - Top 10 des équipements les plus vulnérables.
    $lookup assets.services.service_id -> vulnerabilities.affected_services,
    puis nombre de CVE, CVSS max et nombre de CVE critiques."""
    return db.assets.aggregate([
        {"$lookup": {"from": "vulnerabilities",
                     "let": {"sids": "$services.service_id"},
                     "pipeline": [{"$match": {"$expr": {"$gt": [
                         {"$size": {"$setIntersection": ["$affected_services", "$$sids"]}},
                         0]}}}],
                     "as": "vulns"}},
        {"$project": {"_id": 0, "asset_id": 1, "hostname": 1, "zone": 1,
                      "nb_cve": {"$size": "$vulns"},
                      "cvss_max": {"$max": "$vulns.cvss"},
                      "nb_critical": {"$size": {"$filter": {
                          "input": "$vulns", "cond": {"$gte": ["$$this.cvss", 9.0]}}}}}},
        {"$match": {"nb_cve": {"$gt": 0}}},
        {"$sort": {"nb_critical": -1, "cvss_max": -1, "nb_cve": -1}},
        {"$limit": 10},
    ])


def q6():
    """R6 (pipeline) - Détection de brute force : au moins 10 échecs
    d'authentification depuis la même IP vers le même équipement.
    $match, $group (count, $min, $max), $match après regroupement."""
    return db.events.aggregate([
        {"$match": {"type": "login_failed"}},
        {"$group": {"_id": {"ip": "$source_ip", "asset": "$asset_id"},
                    "echecs": {"$sum": 1},
                    "debut": {"$min": "$timestamp"},
                    "fin": {"$max": "$timestamp"}}},
        {"$match": {"echecs": {"$gte": 10}}},
        {"$project": {"_id": 0, "ip": "$_id.ip", "asset_id": "$_id.asset",
                      "echecs": 1,
                      "duree_sec": {"$divide": [{"$subtract": ["$fin", "$debut"]}, 1000]}}},
        {"$sort": {"echecs": -1}},
    ])


def q7():
    """R7 (pipeline) - Score CVSS moyen et nombre de CVE critiques par zone.
    $lookup, $unwind, $group ($avg, $sum conditionnel), $round."""
    return db.assets.aggregate([
        {"$lookup": {"from": "vulnerabilities",
                     "let": {"sids": "$services.service_id"},
                     "pipeline": [{"$match": {"$expr": {"$gt": [
                         {"$size": {"$setIntersection": ["$affected_services", "$$sids"]}},
                         0]}}}],
                     "as": "vulns"}},
        {"$unwind": "$vulns"},
        {"$group": {"_id": "$zone",
                    "cvss_moyen": {"$avg": "$vulns.cvss"},
                    "nb_cve_critiques": {"$sum": {"$cond": [
                        {"$gte": ["$vulns.cvss", 9.0]}, 1, 0]}},
                    "equipements": {"$addToSet": "$asset_id"}}},
        {"$project": {"_id": 0, "zone": "$_id",
                      "cvss_moyen": {"$round": ["$cvss_moyen", 2]},
                      "nb_cve_critiques": 1,
                      "nb_equipements_vulnerables": {"$size": "$equipements"}}},
        {"$sort": {"cvss_moyen": -1}},
    ])


def q8():
    """R8 (pipeline) - Tableau de bord des journaux en une seule requête.
    $facet : répartition par type, par jour, et top 5 des équipements
    ciblés par des alertes IDS."""
    return db.events.aggregate([
        {"$facet": {
            "par_type": [
                {"$group": {"_id": "$type", "n": {"$sum": 1}}},
                {"$sort": {"n": -1}}],
            "par_jour": [
                {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d",
                                                      "date": "$timestamp"}},
                            "n": {"$sum": 1}}},
                {"$sort": {"_id": 1}}, {"$limit": 7}],
            "top_assets_ids": [
                {"$match": {"type": "ids_alert"}},
                {"$group": {"_id": "$asset_id", "alertes": {"$sum": 1}}},
                {"$sort": {"alertes": -1}}, {"$limit": 5}],
        }},
    ])


QUERIES = [q1, q2, q3, q4, q5, q6, q7, q8]


def main():
    db.client.admin.command("ping")
    chosen = [int(a) for a in sys.argv[1:]] or range(1, len(QUERIES) + 1)
    for i in chosen:
        fn = QUERIES[i - 1]
        doc = fn.__doc__.strip().splitlines()
        print("=" * 78)
        print(doc[0])
        for line in doc[1:]:
            print("   ", line.strip())
        print("-" * 78)
        if fn is q8:
            res = list(fn())[0]
            for key, rows in res.items():
                print(f"  {key}:")
                show(rows)
        else:
            show(fn())
    print("=" * 78)


if __name__ == "__main__":
    main()
