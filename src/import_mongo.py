"""
Import des données JSON dans MongoDB : collections, $jsonSchema, index uniques.
Rejouable : les collections sont recréées à chaque exécution.
Usage :  python src/import_mongo.py
"""
import json
from datetime import datetime
from pathlib import Path

from pymongo import MongoClient, ASCENDING
from pymongo.errors import WriteError

MONGO_URI = "mongodb://localhost:27017"
DB_NAME = "nosql_attack"
DATA = Path(__file__).resolve().parent.parent / "data"

# ---------------------------------------------------------------- $jsonSchema
SCHEMAS = {
    "assets": {
        "bsonType": "object",
        "required": ["asset_id", "hostname", "type", "zone", "ip",
                     "criticality", "sensitive", "services", "connections"],
        "properties": {
            "asset_id": {"bsonType": "string", "pattern": "^AST-[0-9]{3}$"},
            "hostname": {"bsonType": "string"},
            "type": {"bsonType": "string"},
            "zone": {"enum": ["dmz", "lan", "servers", "admin"]},
            "ip": {"bsonType": "string"},
            "criticality": {"bsonType": "int", "minimum": 1, "maximum": 5},
            "sensitive": {"bsonType": "bool"},
            "os": {"bsonType": "object", "required": ["name", "version"]},
            "services": {
                "bsonType": "array",
                "items": {"bsonType": "object",
                          "required": ["service_id", "name", "version", "port"],
                          "properties": {"port": {"bsonType": "int"}}},
            },
            "connections": {
                "bsonType": "array",
                "items": {"bsonType": "object",
                          "required": ["target_asset_id", "port", "protocol"],
                          "properties": {"protocol": {"enum": ["tcp", "udp"]}}},
            },
        },
    },
    "users": {
        "bsonType": "object",
        "required": ["user_id", "username", "role", "privileges", "access"],
        "properties": {
            "user_id": {"bsonType": "string"},
            "username": {"bsonType": "string"},
            "role": {"enum": ["employee", "developer", "it_admin", "dba",
                              "security_analyst", "manager"]},
            "active": {"bsonType": "bool"},
            "privileges": {
                "bsonType": "array",
                "items": {"bsonType": "object",
                          "required": ["privilege_id", "name", "level"]},
            },
            "access": {
                "bsonType": "array",
                "items": {"bsonType": "object",
                          "required": ["asset_id", "protocol"]},
            },
        },
    },
    "vulnerabilities": {
        "bsonType": "object",
        "required": ["cve_id", "cvss", "severity", "affected_services"],
        "properties": {
            "cve_id": {"bsonType": "string", "pattern": "^CVE-[0-9]{4}-[0-9]{4,}$"},
            "cvss": {"bsonType": ["double", "int"], "minimum": 0, "maximum": 10},
            "severity": {"enum": ["low", "medium", "high", "critical"]},
            "affected_services": {"bsonType": "array",
                                  "items": {"bsonType": "string"}},
            "published": {"bsonType": "date"},
        },
    },
    "events": {
        "bsonType": "object",
        "required": ["event_id", "timestamp", "type", "asset_id"],
        "properties": {
            "event_id": {"bsonType": "string"},
            "timestamp": {"bsonType": "date"},
            "type": {"enum": ["login_success", "login_failed", "ids_alert",
                              "privilege_escalation", "file_access",
                              "config_change"]},
            "asset_id": {"bsonType": "string"},
            "user_id": {"bsonType": ["string", "null"]},
            "source_ip": {"bsonType": "string"},
            "details": {"bsonType": "object"},
        },
    },
}

# ---------------------------------------------------------------- index uniques
UNIQUE_INDEXES = {
    "assets": ["asset_id"],
    "users": ["user_id", "username"],
    "vulnerabilities": ["cve_id"],
    "events": ["event_id"],
}


def load(name):
    with open(DATA / f"{name}.json", encoding="utf-8") as f:
        return json.load(f)


def main():
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    db = client[DB_NAME]

    print(f"Import dans la base '{DB_NAME}'")
    for name, schema in SCHEMAS.items():
        # Rejouable : on repart d'une collection vide
        db.drop_collection(name)
        db.create_collection(name, validator={"$jsonSchema": schema},
                             validationLevel="strict", validationAction="error")
        for field in UNIQUE_INDEXES[name]:
            db[name].create_index([(field, ASCENDING)], unique=True,
                                  name=f"uniq_{field}")

        docs = load(name)
        # Conversion des dates texte -> vrai type date BSON
        if name == "events":
            for d in docs:
                d["timestamp"] = datetime.fromisoformat(d["timestamp"])
        if name == "vulnerabilities":
            for d in docs:
                d["published"] = datetime.fromisoformat(d["published"])

        db[name].insert_many(docs)
        print(f"  {name:<16} {db[name].count_documents({}):>5} documents importés")

    # Démonstration : la validation rejette un document invalide
    print("\nTest de validation (doit être rejeté) :")
    try:
        db.assets.insert_one({"asset_id": "XXX", "zone": "mars"})
        print("  ERREUR : le document invalide a été accepté")
    except WriteError:
        print("  OK : document invalide rejeté par $jsonSchema")

    # Démonstration : l'index unique rejette un doublon
    print("Test d'unicité (doit être rejeté) :")
    try:
        doublon = db.assets.find_one({}, {"_id": 0})
        db.assets.insert_one(doublon)
        print("  ERREUR : le doublon a été accepté")
    except Exception as e:
        print(f"  OK : doublon rejeté par l'index unique ({type(e).__name__})")

    print("\nIndex créés :")
    for name in SCHEMAS:
        idx = [i["name"] for i in db[name].list_indexes()]
        print(f"  {name:<16} {idx}")


if __name__ == "__main__":
    main()
