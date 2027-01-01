# Analyse des chemins d'attaque (MongoDB + Neo4j)

**Auteur :** Aymen Ajafari

L'application simule le réseau d'une entreprise. Elle montre par quels chemins un
attaquant peut aller d'un poste compromis jusqu'aux serveurs sensibles, et ce que
change la coupure d'un lien ou l'isolement d'une machine.

- **MongoDB** : base de référence (équipements, utilisateurs, vulnérabilités, journaux).
- **Neo4j** : les mêmes éléments sous forme de graphe, pour calculer les chemins.
- **Streamlit** : l'interface, avec un CRUD complet.

## Prérequis

- Docker Desktop, démarré
- Python (projet testé avec la version 3.15)
- Ports libres : 27017 (MongoDB), 7474 et 7687 (Neo4j), 8501 (application)
- Une connexion Internet (images Docker, paquets Python, affichage du graphe)

## Installation (première fois)

Commandes PowerShell, à lancer depuis ce dossier.

```powershell
# 1. Environnement Python
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Bases de données (attendre environ 30 secondes que Neo4j soit prêt)
docker compose up -d

# 3. Jeu de données de démonstration
.\venv\Scripts\python.exe src\import_mongo.py
.\venv\Scripts\python.exe src\sync_neo4j.py --reset
.\venv\Scripts\python.exe src\algorithms.py
```

Sous macOS ou Linux, remplacer `.\venv\Scripts\python.exe` par `venv/bin/python`
et les `\` par des `/`.

## Lancer l'application

```powershell
docker compose up -d
.\venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

Puis ouvrir http://localhost:8501.

## Les onglets

| Onglet | Contenu |
|---|---|
| Vue d'ensemble | Indicateurs, CVSS par zone, attaques par force brute |
| Équipements critiques | Classement par betweenness, PageRank ou CVSS |
| Chemins d'attaque | Plus court chemin ou chemin le plus facile (Dijkstra) |
| Simulation de coupure | Effet d'une coupure, sans modifier la base |
| Gestion (CRUD) | Consulter, créer, modifier, supprimer |

Le CRUD porte sur les équipements, les utilisateurs et les vulnérabilités. Chaque
écriture modifie MongoDB et Neo4j ; si l'une des deux refuse, aucune n'est modifiée.
Les journaux (`events`) sont en lecture seule : un journal de sécurité ne se modifie pas.

## Revenir aux données de départ

Relancer les trois commandes de l'étape 3. **Tout ce qui a été ajouté ou modifié
dans l'application est alors effacé.**

## Vérifier que tout fonctionne

```powershell
.\venv\Scripts\python.exe src\test_crud.py
```

Le test crée des fiches temporaires, contrôle les deux bases, puis les supprime.

## Organisation du code

| Fichier | Rôle |
|---|---|
| `src/generate_data.py` | Génère les données synthétiques (dossier `data/`) |
| `src/import_mongo.py` | Import MongoDB, validation `$jsonSchema`, index uniques |
| `src/sync_neo4j.py` | Construit le graphe Neo4j depuis MongoDB |
| `src/algorithms.py` | Betweenness, PageRank, Dijkstra (Graph Data Science) |
| `src/performance.py` | Mesures avec et sans index (`perf_results.md`) |
| `src/test_crud.py` | Test du CRUD sur les deux bases |
| `mongo/queries_mongo.py` | 8 requêtes MongoDB, dont 4 agrégations |
| `neo4j/queries_cypher.py` | 10 requêtes Cypher |
| `dashboard/app.py` | Application Streamlit |
| `dashboard/gestion.py` | Interface du CRUD |
| `dashboard/crud.py` | Écritures dans MongoDB et Neo4j |

## En cas de problème

- **« Connexion impossible à MongoDB ou Neo4j »** : vérifier `docker ps`, attendre
  30 secondes, recharger la page.
- **Scores à zéro** : lancer `src\algorithms.py`, puis « Recharger les données ».
- **`empty compose file`** : se placer dans le dossier `projet-nosql`.

Toutes les données sont fictives, y compris les CVE et les dates. Le mot de passe
Neo4j est écrit dans le code car le projet ne tourne qu'en local.
