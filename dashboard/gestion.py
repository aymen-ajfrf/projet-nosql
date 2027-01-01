"""Onglet « Gestion » : interface du CRUD (la logique est dans crud.py)."""
import pandas as pd
import streamlit as st

import crud

ACTIONS = ["Consulter", "Créer", "Modifier", "Supprimer"]
ENTITIES = {
    "Équipements": ("assets", "asset_id", "Asset"),
    "Utilisateurs": ("users", "user_id", "User"),
    "Vulnérabilités": ("vulnerabilities", "cve_id", "Vulnerability"),
}
TABLE_COLUMNS = {
    "assets": ["asset_id", "hostname", "type", "zone", "ip", "criticality", "sensitive"],
    "users": ["user_id", "username", "full_name", "role", "department", "active"],
    "vulnerabilities": ["cve_id", "cvss", "severity", "exploit_available",
                        "patch_available", "description"],
}


def title_of(coll, d):
    if coll == "assets":
        return f"{d['hostname']} ({d['asset_id']}, {d['zone']})"
    if coll == "users":
        return f"{d['username']} ({d['user_id']}, {d['role']})"
    return f"{d['cve_id']} (CVSS {d['cvss']})"


def index_of(options, value):
    return options.index(value) if value in options else 0


def finish(message):
    """Après une écriture : vide les caches, mémorise le message, relance la page."""
    st.session_state["crud_message"] = message
    st.session_state["crud_version"] = st.session_state.get("crud_version", 0) + 1
    st.cache_data.clear()
    st.rerun()


def attempt(action, message):
    try:
        result = action()
    except crud.CrudError as exc:
        st.error(str(exc), title="Enregistrement refusé, aucune base n'a été modifiée")
        return
    finish(message.format(result))


# ======================================================================= formulaires
def asset_form(db, driver, docs, doc, key):
    services = crud.service_catalog(driver)
    names = {d["asset_id"]: title_of("assets", d) for d in docs}
    current = doc or {}
    links = current.get("connections", [])
    others = [i for i in names if i != current.get("asset_id")]
    zones = list(crud.ZONES)

    with st.form(key):
        a, b, c = st.columns(3)
        hostname = a.text_input("Nom d'hôte", current.get("hostname", ""), placeholder="web-dmz-31")
        ip = b.text_input("Adresse IP", current.get("ip", ""), placeholder="10.0.1.200")
        zone = c.selectbox("Zone", zones, index_of(zones, current.get("zone")))
        a, b, c = st.columns(3)
        kind = a.selectbox("Type", crud.ASSET_TYPES, index_of(crud.ASSET_TYPES, current.get("type")))
        os_name = b.text_input("Système", current.get("os", {}).get("name", "Ubuntu Server"))
        os_version = c.text_input("Version du système", current.get("os", {}).get("version", "22.04"))
        a, b = st.columns(2, vertical_alignment="bottom")
        criticality = a.slider("Criticité", 1, 5, current.get("criticality", 2))
        sensitive = b.checkbox("Ressource sensible (cible d'attaque)", current.get("sensitive", False))
        chosen = st.multiselect(
            "Services installés", list(services),
            [s["service_id"] for s in current.get("services", []) if s["service_id"] in services],
            format_func=lambda i: f"{services[i]['name']} {services[i]['version']} "
                                  f"(port {services[i]['port']})")
        normal = st.multiselect("Connexions sortantes normales", others,
                                [x["target_asset_id"] for x in links
                                 if not x.get("misconfigured") and x["target_asset_id"] in names],
                                format_func=names.get)
        bad = st.multiselect("Connexions sortantes mal configurées", others,
                             [x["target_asset_id"] for x in links
                              if x.get("misconfigured") and x["target_asset_id"] in names],
                             format_func=names.get)
        sent = st.form_submit_button("Enregistrer", type="primary", icon=":material/save:")

    if sent:
        def save():
            asset_id = current.get("asset_id")
            return crud.save_asset(db, driver, {
                "hostname": hostname, "ip": ip, "zone": zone, "type": kind,
                "os": {"name": os_name, "version": os_version},
                "criticality": criticality, "sensitive": sensitive,
                "services": [services[i] for i in chosen],
                "connections": crud.build_connections(db, asset_id, normal, bad, links),
            }, asset_id)
        attempt(save, "Équipement {} enregistré dans MongoDB et Neo4j.")


def user_form(db, driver, docs, doc, key):
    privileges = crud.privilege_catalog(driver)
    names = {d["asset_id"]: title_of("assets", d)
             for d in db.assets.find({}, {"asset_id": 1, "hostname": 1, "zone": 1}).sort("asset_id")}
    current = doc or {}
    with st.form(key):
        a, b = st.columns(2)
        username = a.text_input("Identifiant de connexion", current.get("username", ""))
        full_name = b.text_input("Nom complet", current.get("full_name", ""))
        a, b, c = st.columns(3, vertical_alignment="bottom")
        role = a.selectbox("Rôle", crud.ROLES, index_of(crud.ROLES, current.get("role")))
        dept = b.selectbox("Service de l'entreprise", crud.DEPARTMENTS,
                           index_of(crud.DEPARTMENTS, current.get("department")))
        active = c.checkbox("Compte actif", current.get("active", True))
        privs = st.multiselect(
            "Privilèges", list(privileges),
            [p["privilege_id"] for p in current.get("privileges", [])
             if p["privilege_id"] in privileges],
            format_func=lambda i: f"{privileges[i]['name']} (niveau {privileges[i]['level']})")
        access = st.multiselect("Accès aux équipements", list(names),
                                [x["asset_id"] for x in current.get("access", [])
                                 if x["asset_id"] in names], format_func=names.get)
        sent = st.form_submit_button("Enregistrer", type="primary", icon=":material/save:")
    if sent:
        attempt(lambda: crud.save_user(db, driver, {
            "username": username, "full_name": full_name, "role": role, "department": dept,
            "active": active, "privileges": [privileges[i] for i in privs],
            "access": crud.build_access(db, access)}, current.get("user_id")),
            "Utilisateur {} enregistré dans MongoDB et Neo4j.")


def vuln_form(db, driver, docs, doc, key):
    services = crud.service_catalog(driver)
    current = doc or {}
    with st.form(key):
        a, b = st.columns(2)
        cve_id = a.text_input("Identifiant CVE", current.get("cve_id", ""),
                              placeholder="CVE-2025-12345", disabled=doc is not None)
        cvss = b.slider("Score CVSS", 0.0, 10.0, float(current.get("cvss", 5.0)), 0.1)
        description = st.text_input("Description", current.get("description", ""))
        chosen = st.multiselect(
            "Services affectés", list(services),
            [i for i in current.get("affected_services", []) if i in services],
            format_func=lambda i: f"{services[i]['name']} {services[i]['version']}")
        a, b = st.columns(2)
        exploit = a.checkbox("Exploit disponible", current.get("exploit_available", False))
        patch = b.checkbox("Correctif disponible", current.get("patch_available", False))
        sent = st.form_submit_button("Enregistrer", type="primary", icon=":material/save:")
    if sent:
        attempt(lambda: crud.save_vuln(db, driver, {
            "cvss": cvss, "description": description.strip(), "affected_services": chosen,
            "exploit_available": exploit, "patch_available": patch},
            current.get("cve_id", cve_id), is_new=doc is None),
            "Vulnérabilité {} enregistrée dans MongoDB et Neo4j.")


FORMS = {"assets": asset_form, "users": user_form, "vulnerabilities": vuln_form}
DELETE = {"assets": crud.delete_asset, "users": crud.delete_user,
          "vulnerabilities": crud.delete_vuln}


# ======================================================================= vues
def view_table(driver, docs, coll, id_field, node_label):
    search = st.text_input("Rechercher", placeholder="nom, zone, rôle, identifiant…",
                           key=f"search_{coll}").strip().lower()
    table = pd.DataFrame(docs, columns=TABLE_COLUMNS[coll])
    if search:
        mask = table.astype(str).apply(lambda col: col.str.lower().str.contains(search, regex=False))
        table = table[mask.any(axis=1)]
    st.caption(f"{len(table)} résultat(s) sur {len(docs)}")
    st.dataframe(table, hide_index=True, height=300, alt=f"Liste : {coll}")
    if table.empty:
        return

    by_id = {d[id_field]: d for d in docs}
    picked = st.selectbox("Voir la fiche dans les deux bases", table[id_field].tolist(),
                          format_func=lambda i: title_of(coll, by_id[i]), key=f"view_{coll}")
    left, right = st.columns(2)
    with left:
        st.markdown("**MongoDB : le document**")
        st.json(by_id[picked], expanded=1)
    with right:
        st.markdown("**Neo4j : le nœud et ses relations**")
        rows = driver.execute_query(
            f"MATCH (n:{node_label} {{{id_field}: $id}})-[r]-(m) "
            "RETURN CASE WHEN startNode(r) = n THEN 'sortante' ELSE 'entrante' END AS sens, "
            "type(r) AS relation, labels(m)[0] AS noeud, "
            "coalesce(m.hostname, m.username, m.cve_id, m.name) AS nom "
            "ORDER BY relation, sens, nom", id=picked).records
        st.dataframe(pd.DataFrame([r.data() for r in rows],
                                  columns=["sens", "relation", "noeud", "nom"]),
                     hide_index=True, alt="Relations du nœud dans Neo4j")


def view_delete(db, driver, coll, id_field, doc):
    ident = doc[id_field]
    st.warning(f"{title_of(coll, doc)} sera supprimé de MongoDB et de Neo4j.",
               title="Suppression définitive")
    if coll == "assets":
        st.caption("Conséquences : " + ", ".join(
            f"{n} {text}" for text, n in crud.asset_impact(db, ident).items()) + ".")
    sure = st.checkbox("Je confirme la suppression", key=f"sure_{ident}")
    if st.button("Supprimer", type="primary", icon=":material/delete:", disabled=not sure,
                 key=f"delete_{ident}"):
        attempt(lambda: DELETE[coll](db, driver, ident) or ident,
                "{} supprimé de MongoDB et de Neo4j.")


def render(db, driver):
    st.subheader("Gestion des données (CRUD)")
    if message := st.session_state.pop("crud_message", None):
        st.success(message)

    left, right = st.columns(2)
    entity = left.segmented_control("Données", list(ENTITIES), default="Équipements",
                                    required=True, key="crud_entity")
    action = right.segmented_control("Action", ACTIONS, default="Consulter",
                                     required=True, key="crud_action")
    coll, id_field, node_label = ENTITIES[entity]
    docs = list(db[coll].find({}, {"_id": 0}).sort(id_field, 1))
    version = st.session_state.get("crud_version", 0)   # réinitialise les formulaires

    if action == "Consulter":
        view_table(driver, docs, coll, id_field, node_label)
    elif action == "Créer":
        FORMS[coll](db, driver, docs, None, f"new_{coll}_{version}")
    elif not docs:
        st.info("Aucune donnée.")
    else:
        by_id = {d[id_field]: d for d in docs}
        picked = st.selectbox(f"Élément à {action.lower()}", list(by_id),
                              format_func=lambda i: title_of(coll, by_id[i]),
                              key=f"pick_{coll}")
        if action == "Modifier":
            FORMS[coll](db, driver, docs, by_id[picked], f"edit_{picked}_{version}")
        else:
            view_delete(db, driver, coll, id_field, by_id[picked])

    st.caption("Les scores betweenness et PageRank ne changent qu'après "
               "`python src/algorithms.py`. Les chemins et les CVSS sont à jour immédiatement.")
