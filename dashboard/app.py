"""
Dashboard Streamlit - Analyse des chemins d'attaque.

  1. Vue d'ensemble     : indicateurs MongoDB (CVSS par zone, brute force, journaux)
  2. Équipements critiques : scores Neo4j (betweenness, pagerank, CVSS max)
  3. Chemins d'attaque  : plus court chemin ou chemin le moins coûteux (Dijkstra),
                          visualisation interactive (pyvis)
  4. Simulation         : coupure virtuelle d'un lien ou isolement d'un équipement
  5. Gestion            : CRUD équipements / utilisateurs / vulnérabilités (gestion.py, crud.py)

Lancement :  streamlit run dashboard/app.py
"""
import networkx as nx
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from neo4j import GraphDatabase
from pymongo import MongoClient
from pyvis.network import Network

import gestion

st.set_page_config(page_title="Chemins d'attaque", page_icon="🛡️", layout="wide")

ZONE_COLORS = {"dmz": "#e8a33d", "lan": "#4a90d9", "servers": "#7b61c9", "admin": "#d64545"}
# ======================================================================= données
@st.cache_resource
def connections():
    mongo = MongoClient("mongodb://localhost:27017", serverSelectionTimeoutMS=3000)
    mongo.admin.command("ping")
    driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "password12345"))
    driver.verify_connectivity()
    return mongo["nosql_attack"], driver


@st.cache_data(ttl=300)
def load_graph():
    """Charge le graphe des équipements depuis Neo4j (projection des données MongoDB)."""
    _, driver = connections()
    with driver.session() as s:
        nodes = [r.data() for r in s.run("""
            MATCH (a:Asset)
            RETURN a.asset_id AS id, a.hostname AS hostname, a.zone AS zone,
                   a.type AS type, a.ip AS ip, a.sensitive AS sensitive,
                   coalesce(a.max_cvss, 0.0) AS max_cvss,
                   coalesce(a.betweenness, 0.0) AS betweenness,
                   coalesce(a.pagerank, 0.0) AS pagerank
        """)]
        edges = [r.data() for r in s.run("""
            MATCH (a:Asset)-[c:CONNECTS_TO]->(b:Asset)
            RETURN a.asset_id AS src, b.asset_id AS dst, c.port AS port,
                   c.protocol AS protocol, c.misconfigured AS misconfigured,
                   coalesce(c.cost, 1.0) AS cost
        """)]
    return nodes, edges


def build_nx(nodes, edges):
    G = nx.DiGraph()
    for n in nodes:
        G.add_node(n["id"], **n)
    for e in edges:
        G.add_edge(e["src"], e["dst"], **e)
    return G


@st.cache_data(ttl=300)
def mongo_stats():
    db, _ = connections()
    lookup = {"$lookup": {
        "from": "vulnerabilities", "let": {"sids": "$services.service_id"},
        "pipeline": [{"$match": {"$expr": {"$gt": [
            {"$size": {"$setIntersection": ["$affected_services", "$$sids"]}}, 0]}}}],
        "as": "vulns"}}
    zones = list(db.assets.aggregate([
        lookup, {"$unwind": "$vulns"},
        {"$group": {"_id": "$zone", "cvss_moyen": {"$avg": "$vulns.cvss"},
                    "cve_critiques": {"$sum": {"$cond": [{"$gte": ["$vulns.cvss", 9]}, 1, 0]}}}},
        {"$project": {"_id": 0, "zone": "$_id", "cvss_moyen": {"$round": ["$cvss_moyen", 2]},
                      "cve_critiques": 1}},
        {"$sort": {"cvss_moyen": -1}}]))
    brute = list(db.events.aggregate([
        {"$match": {"type": "login_failed"}},
        {"$group": {"_id": {"ip": "$source_ip", "asset": "$asset_id"},
                    "echecs": {"$sum": 1}, "debut": {"$min": "$timestamp"}}},
        {"$match": {"echecs": {"$gte": 10}}},
        {"$project": {"_id": 0, "ip": "$_id.ip", "asset_id": "$_id.asset",
                      "echecs": 1, "debut": 1}},
        {"$sort": {"echecs": -1}}]))
    events = list(db.events.aggregate([
        {"$group": {"_id": "$type", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}]))
    counts = {
        "assets": db.assets.count_documents({}),
        "sensibles": db.assets.count_documents({"sensitive": True}),
        "cve_critiques": db.vulnerabilities.count_documents({"cvss": {"$gte": 9}}),
        "events": db.events.count_documents({}),
    }
    return counts, zones, brute, events


# ======================================================================= helpers
def label(G, node_id):
    d = G.nodes[node_id]
    return f"{d['hostname']} ({node_id}, {d['zone']})"


def find_path(G, src, dst, weighted):
    try:
        if weighted:
            return nx.dijkstra_path(G, src, dst, weight="cost")
        return nx.shortest_path(G, src, dst)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return None


def path_cost(G, path):
    return round(sum(G[a][b]["cost"] for a, b in zip(path, path[1:])), 1)


def reachable_targets(G, src, cutoff=None):
    dist = nx.single_source_shortest_path_length(G, src, cutoff=cutoff)
    return {n: d for n, d in dist.items() if G.nodes[n]["sensitive"]}


def draw(G, paths, height=560):
    """Sous-graphe des chemins (+ voisins directs) avec pyvis."""
    path_nodes = {n for p in paths for n in p}
    path_edges = {(a, b) for p in paths for a, b in zip(p, p[1:])}
    show = set(path_nodes)
    for n in path_nodes:
        show |= set(list(G.successors(n))[:3])

    net = Network(height=f"{height}px", width="100%", directed=True,
                  bgcolor="#ffffff", cdn_resources="remote")
    for n in show:
        d = G.nodes[n]
        on_path = n in path_nodes
        net.add_node(n, label=d["hostname"],
                     title=f"{n} | {d['type']} | {d['ip']} | CVSS max {d['max_cvss']}",
                     color=ZONE_COLORS.get(d["zone"], "#999"),
                     size=26 if on_path else 12,
                     borderWidth=4 if d["sensitive"] else 1,
                     shape="star" if d["sensitive"] else "dot")
    for a, b in G.subgraph(show).edges():
        hot = (a, b) in path_edges
        e = G[a][b]
        net.add_edge(a, b, color="#d62828" if hot else "#cccccc",
                     width=4 if hot else 1, dashes=bool(e["misconfigured"]),
                     title=f"port {e['port']}/{e['protocol']} - coût {e['cost']}")
    net.set_options('{"physics": {"barnesHut": {"springLength": 140}}}')
    # Un onglet masqué a une taille nulle : on recadre le graphe quand il devient visible
    html = net.generate_html().replace("</body>", """<script>
        const recadrer = () => { network.redraw(); network.fit(); };
        new ResizeObserver(recadrer).observe(document.getElementById("mynetwork"));
        network.on("stabilized", recadrer);
        </script></body>""")
    if hasattr(st, "iframe"):
        st.iframe(html, height=height + 20)
    else:  # anciennes versions de Streamlit
        components.html(html, height=height + 20)


# ======================================================================= UI
st.title("🛡️ Analyse des chemins d'attaque")

try:
    connections()
except Exception as exc:
    st.error(f"Connexion impossible à MongoDB ou Neo4j : {exc}\n\n"
             "Vérifier que les conteneurs tournent : `docker ps`")
    st.stop()

nodes, edges = load_graph()
G = build_nx(nodes, edges)
entries = sorted(n for n in G if G.nodes[n]["zone"] in ("dmz", "lan"))
targets = sorted(n for n in G if G.nodes[n]["sensitive"])

with st.sidebar:
    st.header("Paramètres")
    start = st.selectbox("Poste compromis (point d'entrée)", entries,
                         index=entries.index("AST-031") if "AST-031" in entries else 0,
                         format_func=lambda n: label(G, n))
    st.caption("Légende : 🟧 DMZ  🟦 LAN  🟪 Serveurs  🟥 Admin. "
               "Étoile = ressource sensible, pointillés = connexion mal configurée.")
    if st.button("Recharger les données"):
        st.cache_data.clear()
        st.rerun()

tab1, tab2, tab3, tab4, tab5 = st.tabs(["Vue d'ensemble", "Équipements critiques",
                                        "Chemins d'attaque", "Simulation de coupure",
                                        "Gestion (CRUD)"])

# --------------------------------------------------------------- 5. gestion (CRUD)
with tab5:
    gestion.render(*connections())

# --------------------------------------------------------------- 1. vue d'ensemble
with tab1:
    counts, zones, brute, events = mongo_stats()
    c = st.columns(4)
    c[0].metric("Équipements", counts["assets"])
    c[1].metric("Ressources sensibles", counts["sensibles"])
    c[2].metric("CVE critiques (CVSS ≥ 9)", counts["cve_critiques"])
    c[3].metric("Événements journalisés", counts["events"])

    left, right = st.columns(2)
    with left:
        st.subheader("CVSS moyen par zone")
        st.bar_chart(pd.DataFrame(zones).set_index("zone")["cvss_moyen"])
    with right:
        st.subheader("Événements par type")
        st.bar_chart(pd.DataFrame(events).rename(columns={"_id": "type"}).set_index("type")["n"])

    st.subheader("🚨 Attaques par force brute détectées")
    st.dataframe(pd.DataFrame(brute), width="stretch", hide_index=True)

# --------------------------------------------------------------- 2. critiques
with tab2:
    st.subheader("Classement des équipements")
    df = pd.DataFrame(nodes)
    zone_filter = st.multiselect("Zones", ["dmz", "lan", "servers", "admin"],
                                 default=["dmz", "lan", "servers", "admin"])
    sort_by = st.radio("Trier par", ["betweenness", "pagerank", "max_cvss"], horizontal=True,
                       help="betweenness = pivot (point de passage) ; pagerank = cible "
                            "où convergent les flux ; max_cvss = vulnérabilité la plus grave")
    view = (df[df["zone"].isin(zone_filter)]
            .sort_values(sort_by, ascending=False)
            [["id", "hostname", "zone", "type", "ip", "sensitive",
              "max_cvss", "betweenness", "pagerank"]]
            .head(25))
    st.dataframe(view, width="stretch", hide_index=True,
                 column_config={"pagerank": st.column_config.NumberColumn(format="%.3f"),
                                "betweenness": st.column_config.NumberColumn(format="%.1f")})
    if df["betweenness"].max() == 0:
        st.info("Scores à zéro : lancer d'abord `python src/algorithms.py`.")

# --------------------------------------------------------------- 3. chemins
with tab3:
    reach = reachable_targets(G, start)
    c = st.columns(3)
    c[0].metric("Ressources sensibles atteignables", f"{len(reach)} / {len(targets)}")
    c[1].metric("Distance minimale (sauts)", min(reach.values()) if reach else "—")
    c[2].metric("CVSS max du poste compromis", G.nodes[start]["max_cvss"])

    col1, col2 = st.columns(2)
    target = col1.selectbox("Cible", targets, format_func=lambda n: label(G, n),
                            index=targets.index(min(reach, key=reach.get)) if reach else 0)
    mode = col2.radio("Méthode", ["Plus court chemin (sauts)",
                                  "Chemin le moins coûteux (Dijkstra, coût = 10.5 − CVSS)"])
    weighted = mode.startswith("Chemin le moins")

    path = find_path(G, start, target, weighted)
    if not path:
        st.warning("Aucun chemin entre ces deux équipements.")
    else:
        st.success(f"{len(path) - 1} sauts, coût total {path_cost(G, path)} : "
                   + " → ".join(G.nodes[n]["hostname"] for n in path))
        alt = [p for p in nx.all_shortest_paths(G, start, target)][:5] if not weighted else []
        draw(G, [path] + alt)
        if len(alt) > 1:
            st.caption(f"{len(alt)} plus courts chemins de même longueur affichés "
                       "(redondance = cible plus difficile à protéger).")
        st.dataframe(pd.DataFrame([{
            "étape": i, "équipement": G.nodes[n]["hostname"], "zone": G.nodes[n]["zone"],
            "CVSS max": G.nodes[n]["max_cvss"],
            "connexion entrante": (f"port {G[path[i - 1]][n]['port']}"
                                   + (" ⚠ mal configurée" if G[path[i - 1]][n]["misconfigured"] else ""))
            if i else "point d'entrée"} for i, n in enumerate(path)]),
            width="stretch", hide_index=True)

    with st.expander("Requête Cypher équivalente"):
        st.code(f"""MATCH (s:Asset {{asset_id: '{start}'}}), (t:Asset {{asset_id: '{target}'}})
MATCH p = shortestPath((s)-[:CONNECTS_TO*..8]->(t))
RETURN [n IN nodes(p) | n.hostname] AS chemin, length(p) AS sauts""", language="cypher")

# --------------------------------------------------------------- 4. simulation
with tab4:
    st.subheader("Que se passe-t-il si on coupe… ?")
    kind = st.radio("Type de coupure", [
        "Une connexion du chemin vers la cible",
        "Un équipement (isolement)",
        "Toutes les connexions mal configurées"], horizontal=False)

    H = G.copy()
    base_path = find_path(G, start, target, False)
    removed = ""
    if kind.startswith("Une connexion"):
        if not base_path:
            st.warning("Pas de chemin de référence vers la cible choisie (onglet 3).")
        else:
            links = list(zip(base_path, base_path[1:]))
            link = st.selectbox("Connexion à couper", links, format_func=lambda e:
                                f"{G.nodes[e[0]]['hostname']} → {G.nodes[e[1]]['hostname']}")
            H.remove_edge(*link)
            removed = f"la connexion {G.nodes[link[0]]['hostname']} → {G.nodes[link[1]]['hostname']}"
    elif kind.startswith("Un équipement"):
        top = sorted(G, key=lambda n: G.nodes[n]["betweenness"], reverse=True)
        node = st.selectbox("Équipement à isoler (trié par betweenness)",
                            [n for n in top if n != start], format_func=lambda n: label(G, n))
        H.remove_node(node)
        removed = f"l'équipement {G.nodes[node]['hostname']}"
    else:
        bad = [(a, b) for a, b, d in G.edges(data=True) if d["misconfigured"]]
        H.remove_edges_from(bad)
        removed = f"les {len(bad)} connexions mal configurées"

    if st.button("▶ Simuler la coupure", type="primary") and removed:
        before = reachable_targets(G, start)
        after = reachable_targets(H, start)
        new_path = find_path(H, start, target, False) if target in H else None

        st.markdown(f"**Coupure virtuelle : {removed}** (la base Neo4j n'est pas modifiée).")
        c = st.columns(3)
        c[0].metric("Cibles sensibles atteignables", len(after), len(after) - len(before),
                    delta_color="inverse")
        b_min = min(before.values()) if before else 0
        a_min = min(after.values()) if after else 0
        c[1].metric("Distance minimale", a_min if after else "—",
                    (a_min - b_min) if after else None)

        def pairs(graph):
            return sum(len(reachable_targets(graph, s, cutoff=3))
                       for s in entries if s in graph)
        p_before, p_after = pairs(G), pairs(H)
        c[2].metric("Couples (entrée, cible) en ≤ 3 sauts", p_after, p_after - p_before,
                    delta_color="inverse")

        if new_path:
            st.info(f"Chemin de contournement vers {G.nodes[target]['hostname']} "
                    f"({len(new_path) - 1} sauts) : "
                    + " → ".join(G.nodes[n]["hostname"] for n in new_path))
            draw(H, [new_path])
        else:
            st.success(f"{G.nodes[target]['hostname']} n'est plus atteignable depuis ce poste. ✅")
