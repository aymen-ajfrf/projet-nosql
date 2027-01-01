"""
Requêtes Cypher du projet (10 requêtes) : chemins d'attaque, plus courts
chemins, services vulnérables, privilèges, simulation de coupure.

Usage :  python neo4j/queries_cypher.py            (toutes les requêtes)
         python neo4j/queries_cypher.py 9          (seulement la requête 9)
         python neo4j/queries_cypher.py --start AST-045   (autre poste compromis)
"""
import sys

from neo4j import GraphDatabase

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password12345")

# Poste de travail du LAN supposé compromis (point de départ de l'attaquant)
START = "AST-031"

QUERIES = [
    # ------------------------------------------------------------------ C1
    ("C1 - Chemins d'attaque depuis le poste compromis vers une ressource sensible",
     "Parcours de longueur variable (1 à 4 sauts) sur CONNECTS_TO.",
     """
     MATCH p = (src:Asset {asset_id: $start})-[:CONNECTS_TO*1..4]->(t:Asset {sensitive: true})
     RETURN t.hostname AS cible, length(p) AS sauts,
            [n IN nodes(p) | n.hostname] AS chemin
     ORDER BY sauts, cible
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C2
    ("C2 - Plus court chemin vers chaque ressource sensible",
     "shortestPath : distance minimale (en sauts) entre le poste compromis et chaque cible.",
     """
     MATCH (src:Asset {asset_id: $start}), (t:Asset {sensitive: true})
     MATCH p = shortestPath((src)-[:CONNECTS_TO*..8]->(t))
     RETURN t.hostname AS cible, t.type AS type, length(p) AS sauts,
            [n IN nodes(p) | n.hostname] AS chemin
     ORDER BY sauts, cible
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C3
    ("C3 - Nombre de plus courts chemins alternatifs (redondance)",
     "allShortestPaths : plus il y a de chemins de même longueur, plus la cible est difficile à protéger.",
     """
     MATCH (src:Asset {asset_id: $start}), (t:Asset {sensitive: true})
     MATCH p = allShortestPaths((src)-[:CONNECTS_TO*..8]->(t))
     WITH t, length(p) AS sauts, count(p) AS nb_chemins
     RETURN t.hostname AS cible, sauts, nb_chemins
     ORDER BY sauts, nb_chemins DESC
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C4
    ("C4 - Raccourcis dangereux : connexions mal configurées vers la zone sensible",
     "Filtre sur une propriété de relation (misconfigured = true).",
     """
     MATCH (a:Asset)-[c:CONNECTS_TO {misconfigured: true}]->(t:Asset {sensitive: true})
     RETURN a.hostname AS source, a.zone AS zone_source,
            t.hostname AS cible, c.port AS port, c.protocol AS protocole
     ORDER BY zone_source, source
     """),

    # ------------------------------------------------------------------ C5
    ("C5 - Chemins DMZ -> ressource sensible où chaque étape est vulnérable (CVSS >= 7)",
     "Prédicat all() sur les noeuds du chemin : l'attaquant peut exploiter chaque machine.",
     """
     MATCH p = (e:Asset {zone: 'dmz'})-[:CONNECTS_TO*1..3]->(t:Asset {sensitive: true})
     WHERE e.max_cvss >= 7.0
       AND all(n IN nodes(p)[1..] WHERE n.max_cvss >= 7.0)
     RETURN e.hostname AS entree, t.hostname AS cible, length(p) AS sauts,
            [n IN nodes(p) | n.hostname + ' (' + toString(n.max_cvss) + ')'] AS chemin
     ORDER BY sauts
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C6
    ("C6 - Utilisateurs pouvant atteindre une ressource sensible (accès + rebonds)",
     "Accès direct HAS_ACCESS puis 0 à 2 rebonds CONNECTS_TO : privilèges transitifs.",
     """
     MATCH (u:User {active: true})-[:HAS_ACCESS]->(a:Asset)
     MATCH p = (a)-[:CONNECTS_TO*0..2]->(t:Asset {sensitive: true})
     WITH u, count(DISTINCT t) AS cibles_atteignables, min(length(p)) AS rebonds_min
     RETURN u.username AS utilisateur, u.role AS role,
            cibles_atteignables, rebonds_min
     ORDER BY cibles_atteignables DESC, rebonds_min
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C7
    ("C7 - Comptes à privilèges élevés (niveau 5) connectés à des zones exposées",
     "Croisement HAS_PRIVILEGE x HAS_ACCESS : un vol de session sur la DMZ/LAN donne les pleins pouvoirs.",
     """
     MATCH (u:User)-[:HAS_PRIVILEGE]->(p:Privilege)
     WHERE p.level >= 5
     MATCH (u)-[:HAS_ACCESS]->(a:Asset)
     WHERE a.zone IN ['dmz', 'lan']
     RETURN u.username AS utilisateur, u.role AS role,
            collect(DISTINCT p.name) AS privileges,
            collect(DISTINCT a.hostname) AS acces_exposes
     ORDER BY role, utilisateur
     """),

    # ------------------------------------------------------------------ C8
    ("C8 - CVE ayant le plus d'impact (machines touchées, dont sensibles)",
     "Parcours Vulnerability <- Service <- Asset et agrégation conditionnelle.",
     """
     MATCH (v:Vulnerability)<-[:HAS_VULN]-(:Service)<-[:RUNS]-(a:Asset)
     WITH v, count(DISTINCT a) AS machines,
          count(DISTINCT CASE WHEN a.sensitive THEN a END) AS sensibles
     RETURN v.cve_id AS cve, v.cvss AS cvss, v.exploit_available AS exploit,
            machines, sensibles
     ORDER BY sensibles DESC, cvss DESC
     LIMIT 10
     """),

    # ------------------------------------------------------------------ C9
    # La simulation est faite en deux requêtes (avant / après), voir run_c9()
    ("C9 - Simulation : impact de la correction des connexions mal configurées",
     "Nombre de couples (machine DMZ/LAN, ressource sensible) atteignables en <= 3 sauts, "
     "avant et après coupure virtuelle des liens misconfigured (le graphe n'est pas modifié).",
     None),

    # ------------------------------------------------------------------ C10
    ("C10 - Matrice des flux entre zones réseau",
     "Agrégation des relations CONNECTS_TO par zone source et zone destination.",
     """
     MATCH (a:Asset)-[c:CONNECTS_TO]->(b:Asset)
     RETURN a.zone AS de, b.zone AS vers, count(*) AS connexions,
            sum(CASE WHEN c.misconfigured THEN 1 ELSE 0 END) AS mal_configurees
     ORDER BY de, vers
     """),
]

C9_BEFORE = """
MATCH (s:Asset) WHERE s.zone IN ['dmz', 'lan']
MATCH (t:Asset {sensitive: true})
MATCH p = shortestPath((s)-[:CONNECTS_TO*..3]->(t))
RETURN count(p) AS couples
"""

C9_AFTER = """
MATCH (s:Asset) WHERE s.zone IN ['dmz', 'lan']
MATCH (t:Asset {sensitive: true})
MATCH p = shortestPath((s)-[:CONNECTS_TO*..3]->(t))
WHERE all(r IN relationships(p) WHERE NOT r.misconfigured)
RETURN count(p) AS couples
"""


def show(records, limit=10):
    rows = [r.data() for r in records]
    for r in rows[:limit]:
        print("   ", r)
    if len(rows) > limit:
        print(f"    ... ({len(rows)} résultats au total)")
    print(f"    -> {len(rows)} résultat(s)")


def run_c9(session):
    before = session.run(C9_BEFORE).single()["couples"]
    after = session.run(C9_AFTER).single()["couples"]
    print(f"    Avant coupure : {before} couples (source exposée, cible sensible) atteignables en <= 3 sauts")
    print(f"    Après coupure : {after} couples")
    if before:
        print(f"    Réduction de la surface d'attaque : {before - after} couples "
              f"({100 * (before - after) / before:.1f} %)")


def main():
    args = sys.argv[1:]
    start = START
    if "--start" in args:
        i = args.index("--start")
        start = args[i + 1]
        del args[i:i + 2]
    chosen = [int(a) for a in args] or range(1, len(QUERIES) + 1)

    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    driver.verify_connectivity()
    with driver.session() as s:
        host = s.run("MATCH (a:Asset {asset_id: $id}) RETURN a.hostname AS h, a.zone AS z",
                     id=start).single()
        print(f"Poste compromis : {start} ({host['h']}, zone {host['z']})" if host
              else f"ATTENTION : {start} introuvable")
        for i in chosen:
            title, desc, query = QUERIES[i - 1]
            print("=" * 78)
            print(title)
            print("   ", desc)
            print("-" * 78)
            if query is None:
                run_c9(s)
            else:
                show(s.run(query, start=start))
    print("=" * 78)
    driver.close()


if __name__ == "__main__":
    main()
