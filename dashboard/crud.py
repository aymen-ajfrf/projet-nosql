"""
CRUD sur les équipements, les utilisateurs et les vulnérabilités.

MongoDB est la base de référence, Neo4j en est la projection sous forme de graphe.
Chaque écriture doit donc toucher les deux bases. Ordre suivi (voir double_write) :

  1. ouvrir une transaction Neo4j et y exécuter les requêtes Cypher (non validées)
  2. écrire dans MongoDB (contrôles $jsonSchema et index uniques)
  3. valider (commit) la transaction Neo4j

Si l'étape 1 ou 2 échoue, la transaction Neo4j est annulée et rien n'est écrit.
Seul un échec du commit final laisserait un écart : relancer alors
`python src/sync_neo4j.py --reset` pour reconstruire le graphe depuis MongoDB.
"""
import ipaddress
import re
import sys
from datetime import datetime
from pathlib import Path

from pymongo.errors import DuplicateKeyError, WriteError

sys.path.append(str(Path(__file__).resolve().parent.parent / "src"))
from sync_neo4j import Q_RISK  # noqa: E402  (même calcul de risque que la synchronisation)

# Valeurs par défaut de chaque zone (identiques à generate_data.py)
ZONES = {"dmz": 2, "lan": 1, "servers": 3, "admin": 5}   # zone -> criticité
ASSET_TYPES = ["web_server", "proxy", "mail_server", "workstation", "laptop",
               "app_server", "file_server", "domain_controller", "database_server"]
ROLES = ["employee", "developer", "it_admin", "dba", "security_analyst", "manager"]
DEPARTMENTS = ["IT", "Finance", "RH", "R&D", "Ventes", "Direction"]


class CrudError(Exception):
    """Erreur à afficher telle quelle à l'utilisateur."""


# ======================================================================= outils
def severity(score):
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    return "medium" if score >= 4.0 else "low"


def next_id(coll, field, prefix):
    """Prochain identifiant libre : AST-200 -> AST-201."""
    numbers = [int(d[field].split("-")[1]) for d in coll.find({}, {field: 1})]
    return f"{prefix}-{max(numbers, default=0) + 1:03d}"


def double_write(driver, statements, mongo_write):
    """Écrit dans Neo4j et MongoDB : les deux réussissent, ou aucune."""
    try:
        with driver.session() as session, session.begin_transaction() as tx:
            for query, params in statements:
                tx.run(query, **params).consume()
            mongo_write()
            tx.commit()      # sans commit, la sortie du bloc annule la transaction
    except DuplicateKeyError as exc:
        fields = ", ".join((exc.details or {}).get("keyValue", {})) or "identifiant"
        raise CrudError(f"Valeur déjà utilisée ({fields}) : refusé par l'index unique.") from exc
    except WriteError as exc:
        if exc.code == 121:
            raise CrudError("Document invalide : refusé par la validation $jsonSchema.") from exc
        raise


def must_match(result):
    if result.matched_count == 0:
        raise CrudError("Document introuvable : il a peut-être été supprimé entre-temps.")


# ======================================================================= catalogues
def service_catalog(driver):
    """service_id -> service (nœuds :Service, partagés par les équipements)."""
    rows = driver.execute_query(
        "MATCH (s:Service) RETURN s.service_id AS service_id, s.name AS name, "
        "s.version AS version, s.port AS port ORDER BY name, version").records
    return {r["service_id"]: r.data() for r in rows}


def privilege_catalog(driver):
    rows = driver.execute_query(
        "MATCH (p:Privilege) RETURN p.privilege_id AS privilege_id, p.name AS name, "
        "p.level AS level ORDER BY level, name").records
    return {r["privilege_id"]: r.data() for r in rows}


# ======================================================================= ASSETS
Q_ASSET_SAVE = """
MERGE (a:Asset {asset_id: $id})
SET a += $props
WITH a
OPTIONAL MATCH (a)-[old:RUNS|CONNECTS_TO]->()
DELETE old
"""
Q_ASSET_SERVICES = """
MATCH (a:Asset {asset_id: $id})
UNWIND $services AS r
MERGE (s:Service {service_id: r.service_id})
SET s.name = r.name, s.version = r.version, s.port = r.port
MERGE (a)-[:RUNS]->(s)
"""
Q_ASSET_CONNECTIONS = """
MATCH (a:Asset {asset_id: $id})
UNWIND $connections AS r
MATCH (b:Asset {asset_id: r.target_asset_id})
MERGE (a)-[c:CONNECTS_TO]->(b)
SET c.port = r.port, c.protocol = r.protocol, c.misconfigured = r.misconfigured
"""


def build_connections(db, asset_id, normal, misconfigured, previous=()):
    """Construit le tableau `connections` ; le port vient d'un service de la cible."""
    both = set(normal) & set(misconfigured)
    if both:
        raise CrudError(f"Connexion à la fois normale et mal configurée : {', '.join(sorted(both))}.")
    if asset_id in normal or asset_id in misconfigured:
        raise CrudError("Un équipement ne peut pas se connecter à lui-même.")
    known = {c["target_asset_id"]: c for c in previous}
    result = []
    for target_id in [*normal, *misconfigured]:
        if target_id in known:                       # on garde le port existant
            port, protocol = known[target_id]["port"], known[target_id]["protocol"]
        else:
            target = db.assets.find_one({"asset_id": target_id}, {"services": 1})
            if not target or not target["services"]:
                raise CrudError(f"Cible {target_id} introuvable ou sans service.")
            port = target["services"][0]["port"]
            protocol = "udp" if port == 53 else "tcp"
        result.append({"target_asset_id": target_id, "port": port, "protocol": protocol,
                       "misconfigured": target_id in misconfigured})
    return result


def save_asset(db, driver, fields, asset_id=None):
    """Crée (asset_id=None) ou modifie un équipement. Retourne son identifiant."""
    is_new = asset_id is None
    asset_id = asset_id or next_id(db.assets, "asset_id", "AST")
    fields = {**fields, "hostname": fields["hostname"].strip(), "ip": fields["ip"].strip()}

    if not fields["hostname"]:
        raise CrudError("Le nom d'hôte est obligatoire.")
    if not fields["services"]:
        raise CrudError("Choisir au moins un service.")
    try:
        ipaddress.IPv4Address(fields["ip"])
    except ValueError as exc:
        raise CrudError(f"Adresse IP invalide : {fields['ip'] or '(vide)'}.") from exc
    for name, text in (("hostname", "Nom d'hôte"), ("ip", "Adresse IP")):
        if db.assets.find_one({name: fields[name], "asset_id": {"$ne": asset_id}}):
            raise CrudError(f"{text} déjà utilisé(e) : {fields[name]}.")

    fields["subnet"] = fields["ip"].rsplit(".", 1)[0] + ".0/24"
    props = {k: fields[k] for k in ("hostname", "type", "zone", "ip", "subnet",
                                    "criticality", "sensitive")}
    props |= {"os_name": fields["os"]["name"], "os_version": fields["os"]["version"]}
    statements = [
        (Q_ASSET_SAVE, {"id": asset_id, "props": props}),
        (Q_ASSET_SERVICES, {"id": asset_id, "services": fields["services"]}),
        (Q_ASSET_CONNECTIONS, {"id": asset_id, "connections": fields["connections"]}),
        (Q_RISK, {}),
    ]

    def write():
        if is_new:
            db.assets.insert_one({"asset_id": asset_id, "agents": [], **fields})
        else:   # $set conserve les attributs optionnels (hardware, firewall...)
            must_match(db.assets.update_one({"asset_id": asset_id}, {"$set": fields}))

    double_write(driver, statements, write)
    return asset_id


def asset_impact(db, asset_id):
    """Ce que la suppression d'un équipement va retirer ailleurs."""
    return {
        "connexions entrantes": db.assets.count_documents({"connections.target_asset_id": asset_id}),
        "accès utilisateurs": db.users.count_documents({"access.asset_id": asset_id}),
        "événements conservés": db.events.count_documents({"asset_id": asset_id}),
    }


def delete_asset(db, driver, asset_id):
    """Supprime l'équipement et les références vers lui (les journaux sont conservés)."""
    def write():
        db.assets.update_many({"connections.target_asset_id": asset_id},
                              {"$pull": {"connections": {"target_asset_id": asset_id}}})
        db.users.update_many({"access.asset_id": asset_id},
                             {"$pull": {"access": {"asset_id": asset_id}}})
        db.assets.delete_one({"asset_id": asset_id})

    double_write(driver, [("MATCH (a:Asset {asset_id: $id}) DETACH DELETE a", {"id": asset_id})],
                 write)


# ======================================================================= USERS
Q_USER_SAVE = """
MERGE (u:User {user_id: $id})
SET u += $props
WITH u
OPTIONAL MATCH (u)-[old:HAS_PRIVILEGE|HAS_ACCESS]->()
DELETE old
"""
Q_USER_PRIVILEGES = """
MATCH (u:User {user_id: $id})
UNWIND $privileges AS r
MERGE (p:Privilege {privilege_id: r.privilege_id})
SET p.name = r.name, p.level = r.level
MERGE (u)-[:HAS_PRIVILEGE]->(p)
"""
Q_USER_ACCESS = """
MATCH (u:User {user_id: $id})
UNWIND $access AS r
MATCH (a:Asset {asset_id: r.asset_id})
MERGE (u)-[h:HAS_ACCESS]->(a)
SET h.protocol = r.protocol
"""


def build_access(db, asset_ids):
    """Accès RDP vers les machines Windows, SSH vers les autres."""
    docs = db.assets.find({"asset_id": {"$in": list(asset_ids)}}, {"asset_id": 1, "os": 1})
    return [{"asset_id": d["asset_id"],
             "protocol": "rdp" if d["os"]["name"].startswith("Windows") else "ssh"} for d in docs]


def save_user(db, driver, fields, user_id=None):
    is_new = user_id is None
    user_id = user_id or next_id(db.users, "user_id", "USR")
    fields = {**fields, "username": fields["username"].strip(),
              "full_name": fields["full_name"].strip()}
    if not fields["username"] or not fields["full_name"]:
        raise CrudError("L'identifiant de connexion et le nom complet sont obligatoires.")
    fields["email"] = f"{fields['username']}@entreprise.local"

    props = {k: fields[k] for k in ("username", "full_name", "role", "department", "active")}
    statements = [
        (Q_USER_SAVE, {"id": user_id, "props": props}),
        (Q_USER_PRIVILEGES, {"id": user_id, "privileges": fields["privileges"]}),
        (Q_USER_ACCESS, {"id": user_id, "access": fields["access"]}),
    ]

    def write():
        if is_new:
            db.users.insert_one({"user_id": user_id, **fields})
        else:
            must_match(db.users.update_one({"user_id": user_id}, {"$set": fields}))

    double_write(driver, statements, write)
    return user_id


def delete_user(db, driver, user_id):
    double_write(driver, [("MATCH (u:User {user_id: $id}) DETACH DELETE u", {"id": user_id})],
                 lambda: db.users.delete_one({"user_id": user_id}))


# ======================================================================= VULNERABILITIES
Q_VULN_SAVE = """
MERGE (v:Vulnerability {cve_id: $id})
SET v += $props
WITH v
OPTIONAL MATCH (v)<-[old:HAS_VULN]-()
DELETE old
"""
Q_VULN_SERVICES = """
MATCH (v:Vulnerability {cve_id: $id})
UNWIND $services AS sid
MATCH (s:Service {service_id: sid})
MERGE (s)-[:HAS_VULN]->(v)
"""


def save_vuln(db, driver, fields, cve_id, is_new):
    cve_id = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise CrudError("Identifiant CVE invalide (exemple attendu : CVE-2025-12345).")
    if not fields["affected_services"]:
        raise CrudError("Choisir au moins un service affecté.")
    fields = {**fields, "cvss": float(fields["cvss"]), "severity": severity(fields["cvss"])}

    props = {k: fields[k] for k in ("cvss", "severity", "exploit_available",
                                    "patch_available", "description")}
    statements = [
        (Q_VULN_SAVE, {"id": cve_id, "props": props}),
        (Q_VULN_SERVICES, {"id": cve_id, "services": fields["affected_services"]}),
        (Q_RISK, {}),       # le CVSS max des équipements touchés peut changer
    ]

    def write():
        if is_new:
            today = datetime.combine(datetime.now().date(), datetime.min.time())
            db.vulnerabilities.insert_one({"cve_id": cve_id, "published": today, **fields})
        else:
            must_match(db.vulnerabilities.update_one({"cve_id": cve_id}, {"$set": fields}))

    double_write(driver, statements, write)
    return cve_id


def delete_vuln(db, driver, cve_id):
    double_write(driver, [("MATCH (v:Vulnerability {cve_id: $id}) DETACH DELETE v", {"id": cve_id}),
                          (Q_RISK, {})],
                 lambda: db.vulnerabilities.delete_one({"cve_id": cve_id}))
