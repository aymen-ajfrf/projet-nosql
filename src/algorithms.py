"""
Algorithmes de graphe (Neo4j Graph Data Science) + validation networkx.

  A1  Betweenness centrality : équipements "pivots" par lesquels passent
      le plus de plus courts chemins (points de passage obligés d'une attaque).
  A2  PageRank : équipements les plus "atteignables" (beaucoup de flux entrants
      venant eux-mêmes d'équipements importants).
  A3  Degree centrality : nombre de connexions sortantes / entrantes (référence simple).
  A4  Dijkstra pondéré : chemin d'attaque le moins coûteux, le coût d'un saut
      étant 10.5 - CVSS max de la machine visée (machine très vulnérable = saut facile).
  A5  Simulation : isolement du pivot n°1 et mesure de la surface d'attaque restante.

Les scores A1/A2 sont écrits dans Neo4j (propriétés betweenness, pagerank)
pour être réutilisés par le dashboard.

Usage :  python src/algorithms.py  [--start AST-031]
"""
import sys

import networkx as nx
from neo4j import GraphDatabase

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password12345")
GRAPH = "attack"
START = "AST-031"


def title(t):
    print("\n" + "=" * 78)
    print(t)
    print("-" * 78)


def top(session, proc, k=10):
    q = f"""
    CALL {proc}.stream('{GRAPH}')
    YIELD nodeId, score
    WITH gds.util.asNode(nodeId) AS a, score
    RETURN a.asset_id AS id, a.hostname AS hostname, a.zone AS zone, score
    ORDER BY score DESC LIMIT $k
    """
    return [r.data() for r in session.run(q, k=k)]


def print_rows(rows, score_fmt="{:.4f}"):
    for i, r in enumerate(rows, 1):
        print(f"  {i:>2}. {r['hostname']:<22} {r['zone']:<8} " + score_fmt.format(r["score"]))


def main():
    start = START
    if "--start" in sys.argv:
        start = sys.argv[sys.argv.index("--start") + 1]

    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    driver.verify_connectivity()
    with driver.session() as s:
        try:
            version = s.run("RETURN gds.version() AS v").single()["v"]
        except Exception:
            print("ERREUR : le plugin Graph Data Science n'est pas disponible.")
            print("Vérifier NEO4J_PLUGINS dans docker-compose.yml puis : docker compose restart neo4j")
            return
        print(f"Graph Data Science version {version}")

        # ---------------------------------------------------- projection
        s.run("CALL gds.graph.drop($g, false) YIELD graphName RETURN graphName", g=GRAPH).consume()
        proj = s.run("""
            CALL gds.graph.project($g, 'Asset', {CONNECTS_TO: {properties: 'cost'}})
            YIELD nodeCount, relationshipCount
            RETURN nodeCount, relationshipCount
        """, g=GRAPH).single()
        print(f"Graphe projeté en mémoire : {proj['nodeCount']} équipements, "
              f"{proj['relationshipCount']} connexions")

        # ---------------------------------------------------- A1 betweenness
        title("A1 - Betweenness centrality (top 10 des équipements pivots)")
        bet = top(s, "gds.betweenness")
        print_rows(bet, "{:.1f}")
        s.run(f"CALL gds.betweenness.write('{GRAPH}', {{writeProperty: 'betweenness'}})").consume()

        # ---------------------------------------------------- A2 pagerank
        title("A2 - PageRank (top 10 des équipements les plus atteignables)")
        pr = top(s, "gds.pageRank")
        print_rows(pr)
        s.run(f"CALL gds.pageRank.write('{GRAPH}', {{writeProperty: 'pagerank'}})").consume()

        # ---------------------------------------------------- A3 degree
        title("A3 - Degree centrality (top 10, connexions sortantes)")
        deg = top(s, "gds.degree")
        print_rows(deg, "{:.0f}")

        # ---------------------------------------------------- comparaison
        title("Comparaison des algorithmes (recouvrement des top 10)")
        sb, sp, sd = ({r["id"] for r in x} for x in (bet, pr, deg))
        print(f"  Betweenness ∩ PageRank : {len(sb & sp)}/10   {sorted(sb & sp)}")
        print(f"  Betweenness ∩ Degree   : {len(sb & sd)}/10")
        print(f"  PageRank    ∩ Degree   : {len(sp & sd)}/10")
        zones = {}
        for r in bet:
            zones[r["zone"]] = zones.get(r["zone"], 0) + 1
        print(f"  Zones des pivots (betweenness) : {zones}")
        print("  Lecture : la betweenness repère les machines de transit (points de\n"
              "  passage entre zones), le PageRank les destinations où convergent les\n"
              "  flux. Le degré seul ne distingue pas ces deux rôles.")

        # ---------------------------------------------------- A4 dijkstra
        title(f"A4 - Dijkstra pondéré : chemin d'attaque le moins coûteux depuis {start}")
        rows = [r.data() for r in s.run("""
            MATCH (src:Asset {asset_id: $start})
            CALL gds.allShortestPaths.dijkstra.stream($g, {
                sourceNode: src, relationshipWeightProperty: 'cost'})
            YIELD targetNode, totalCost, nodeIds
            WITH gds.util.asNode(targetNode) AS t, totalCost, nodeIds
            WHERE t.sensitive
            RETURN t.hostname AS cible, round(totalCost, 1) AS cout,
                   size(nodeIds) - 1 AS sauts,
                   [n IN nodeIds | gds.util.asNode(n).hostname] AS chemin
            ORDER BY cout LIMIT 5
        """, start=start, g=GRAPH)]
        for r in rows:
            print(f"  coût {r['cout']:>5}  ({r['sauts']} sauts)  " + " -> ".join(r["chemin"]))

        # ---------------------------------------------------- A5 simulation pivot
        pivot = bet[0]
        title(f"A5 - Simulation : isolement du pivot n°1 ({pivot['hostname']})")
        q_reach = """
            MATCH (s:Asset) WHERE s.zone IN ['dmz', 'lan']
            MATCH (t:Asset {sensitive: true})
            MATCH p = shortestPath((s)-[:CONNECTS_TO*..3]->(t))
            WHERE none(n IN nodes(p) WHERE n.asset_id = $pivot)
            RETURN count(p) AS couples
        """
        before = s.run(q_reach, pivot="__aucun__").single()["couples"]
        after = s.run(q_reach, pivot=pivot["id"]).single()["couples"]
        print(f"  Couples (source exposée, cible sensible) en <= 3 sauts : "
              f"{before} -> {after}  (-{before - after})")

        # ---------------------------------------------------- validation networkx
        title("Validation : betweenness recalculée avec networkx")
        edges = s.run("MATCH (a:Asset)-[:CONNECTS_TO]->(b:Asset) "
                      "RETURN a.asset_id AS a, b.asset_id AS b")
        G = nx.DiGraph()
        G.add_nodes_from(r["id"] for r in s.run("MATCH (a:Asset) RETURN a.asset_id AS id"))
        G.add_edges_from((r["a"], r["b"]) for r in edges)
        nxb = nx.betweenness_centrality(G, normalized=False)
        nx_top = sorted(nxb, key=nxb.get, reverse=True)[:10]
        gds_top = [r["id"] for r in bet]
        ecart = max(abs(nxb[r["id"]] - r["score"]) for r in bet)
        print(f"  Top 10 identique (GDS vs networkx) : {set(nx_top) == set(gds_top)}")
        print(f"  Écart maximal des scores sur le top 10 : {ecart:.6f}")

        s.run("CALL gds.graph.drop($g, false) YIELD graphName RETURN graphName", g=GRAPH).consume()
    driver.close()
    print("\nScores écrits dans Neo4j : Asset.betweenness, Asset.pagerank")


if __name__ == "__main__":
    main()
