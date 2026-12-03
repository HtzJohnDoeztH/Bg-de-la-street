# Mr.Holmes — catalogue d'outils et plan d'intégration P6

## Source et statut

- Dépôt amont : `https://github.com/Lucksi/Mr.Holmes` (GPLv3, version `T.G.D-1.0.4`).
- Commit épinglé : `028bffba615c8b95db4cf1babe1b0e5925237eb4`.
- Emplacement local : `vendor/mrholmes/` (submodule Git, code non copié dans notre historique).
- Statut : corpus tiers en **lecture seule**, jamais installé ni exécuté.
- La licence GPLv3 reste dans le submodule. Toute copie ou adaptation de code dans notre dépôt devra être revue pour conformité GPLv3.

## Invariant actuel

`Mr.Holmes` ne doit pas être exécuté tel quel : son installation utilise `sudo`/`apt`, son interface est en PHP, il configure Tor/proxys et son scanner de ports est actif.

Pour que Bg de la street utilise ses **capacités** en P6, il faudra :

1. une décision humaine signée qui autorise explicitement les modules retenus (pas de signature par l'agent) ;
2. des adaptateurs qui n'exécutent ni menus interactifs, ni installation, ni Tor, ni GUI, ni scanner de ports ;
3. une extension de `policy/scope.json` pour chaque nouvelle source, avec risque R0 et limites de débit.

## Modules

| Module | Rôle | Risque | P6 |
| --- | --- | --- | --- |
| `Core/Searcher.py` | énumération de pseudos sur des sites publics + dorks | R0 (volume, ToS) | adaptateur username |
| `Core/Searcher_website.py` | domaine : robots, réputation, trace, whois, dorks, cartes | R0/R0+ (whoisxmlapi à clé, `whois` en subprocess, `ip-api` en HTTP) | adaptateur domain (P3/P6) |
| `Core/Searcher_phone.py` | validation/recherche de numéro | R0/R0+ (dorks, sources publiques) | adaptateur phone |
| `Core/E_Mail.py` | dorks email + vérification | R0+ (whoisxmlapi à clé) | adaptateur email |
| `Core/Searcher_person.py` | recherche de personne par nom | R0 | adaptateur person |
| `Core/Dork.py` | dorks Google/Yandex | R0+ (ToS, anti-bot) | optionnel, via API de recherche |
| `Core/Decoder.py` | décodage local de rapports | utilitaire | non prioritaire |
| `Core/PDF_Converter.py` | génération PDF locale | utilitaire | hors OSINT |
| `Core/Transfer.py` | transfert de rapports par QR | utilitaire | hors OSINT |
| `Core/Session.py` | options de session/proxys/Tor | exclu | non |
| `Core/Port_Scanner.py` | scan de ports | R1 (actif) | refusé sans autorisation signée |
| `Core/Update.py` | `git clone`/mise à jour via `os.system` | exclu | non |
| `Core/config.py` | configuration globale, clés API, proxys | exclu | non |

Modules de support à examiner avant toute réutilisation :

- `Core/Support/Username/Scraper.py` et `Get_Posts.py` : matrices de sites et scraping ;
- `Core/Support/Websites/Scanner.py` : scan de ports (R1) ;
- `Core/Support/Mail/Lookup.py` et `Mail_Validator.py` : vérification email à clé ;
- `Core/Support/Phone/Numbers.py` et `Person/Scraper.py` : logique métier ;
- `Core/Support/Creds.py`, `Notification*`, `Proxies.py` : secrets, envoi d'emails, proxys — à ne pas exposer.

Dépendances amont : `requests`, `beautifulsoup4`, `phonenumbers`, `pdfkit`, `PyQRCode`, `stem` (Tor). Le projet Bg de la street est actuellement en stdlib seule ; ajouter une dépendance est une décision séparée.

## Sources externes observées

- `http://ip-api.com/json/` (HTTP, quotas, usage non commercial) ;
- `https://*.whoisxmlapi.com/...` (clé API, offre payante) ;
- `https://nominatim.openstreetmap.org/search` (politique d'usage OSM) ;
- `https://www.google.com/maps/...`, Google/Yandex dorks (ToS, anti-bot) ;
- commande système `whois` (subprocess).

Aucune clé API ni configuration personnelle ne doit être copiée dans le dépôt. Les secrets viendront de l'environnement, jamais de `vendor/mrholmes/Configuration/`.

## Adaptateurs P6

Le socle P6 doit exposer une interface stable, sans dépendre des menus Mr.Holmes :

- `username(pseudo)`, `domain(cible)`, `email(adresse)`, `phone(numero)` ;
- entrée normalisée et validée par `tools/preflight.py` ;
- sortie = observations normalisées (source, url, valeur, horodatage, confiance) ;
- aucune impression console, aucun fichier de rapport, aucune notification ;
- chaque collecte produit un brouillon d'évidence via `tools/evidence.py`, jamais un `aef record` direct ;
- limites de débit et cache par source ;
- HTTPS uniquement, pas de Tor, pas de proxys, pas de `whois` en subprocess (préférer RDAP).

Deux voies possibles, à trancher en P6 :

1. **Réimplémentation ciblée** des fonctions utiles dans nos connecteurs (recommandé : maîtrise du risque et de la licence) ;
2. **Import du code épinglé** après revue, avec adaptation des globales et conformité GPLv3.

## Ordre P6

1. email, téléphone, puis compléments username (objectif utilisateur) ;
2. domaine si non couvert en P3 ;
3. personne et dorks en dernier, selon la valeur et les limites des sources.

Le scanner de ports, l'installateur, la GUI PHP, Tor/proxys et l'auto-update restent hors périmètre.

## Critères d'acceptation

- décision signée autorisant chaque module retenu ;
- sources ajoutées à `policy/scope.json` en R0 avec limites ;
- adaptateurs testés hors réseau avec fixtures ;
- aucun secret dans le dépôt ;
- pipeline évidence et CI verts ;
- documentation mise à jour (ce fichier + `AGENTS.md`).
