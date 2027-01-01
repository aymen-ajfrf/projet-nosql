# Mesures de performance (avant / après index)

Chaque temps est une moyenne sur 200 exécutions.

## MongoDB : explain("executionStats")

| Requête | Index | Stage | Résultats | Docs examinés | Clés examinées | Temps moyen (ms) |
|---|---|---|---|---|---|---|
| M1 - Échecs de connexion d'une IP (brute force) | sans | COLLSCAN | 25 | 600 | 0 | 1.152 |
| M1 - Échecs de connexion d'une IP (brute force) | `idx_ip_type` | IXSCAN | 25 | 25 | 25 | 0.944 |
| M2 - Équipements DMZ exposant OpenSSH (champ imbriqué, index multikey) | sans | COLLSCAN | 9 | 200 | 0 | 1.062 |
| M2 - Équipements DMZ exposant OpenSSH (champ imbriqué, index multikey) | `idx_service_zone` | IXSCAN | 9 | 9 | 9 | 0.964 |

## Neo4j : PROFILE

| Requête | Index | Opérateur de départ | db hits | Temps moyen (ms) |
|---|---|---|---|---|
| N1 - Recherche d'un équipement par nom d'hôte | sans | NodeByLabelScan | 402 | 6.377 |
| N1 - Recherche d'un équipement par nom d'hôte | `perf_asset_hostname` | NodeIndexSeek | 3 | 4.696 |
| N2 - Accès d'un utilisateur par username | sans | NodeByLabelScan | 214 | 4.272 |
| N2 - Accès d'un utilisateur par username | `perf_user_username` | NodeIndexSeek | 15 | 3.610 |

Lecture : avec index, MongoDB passe d'un parcours complet (COLLSCAN) à un parcours
d'index (IXSCAN) et n'examine plus que les documents utiles ; Neo4j remplace le
parcours de tous les noeuds du label (NodeByLabelScan) par une recherche dans
l'index (NodeIndexSeek), ce qui réduit fortement les db hits. Sur un petit volume
les temps restent proches ; l'écart grandit avec le nombre de documents/noeuds.
