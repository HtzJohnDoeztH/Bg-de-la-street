# Bg de la street — veille supply-chain logicielle

Projet local piloté par **AEF 2.0.0** (`agent-evolution-framework`), initialisé le
2026-12-01. Rôle primaire : `supplychain-veille-agent`, instance
`bg-de-la-street`.

Bg de la street observe les signaux de compromission de la chaîne d'approvisionnement
(typosquat, dependency confusion, substitution d'artefacts) et construit une
connaissance **probatoire** : chaque affirmation remonte à un enregistrement
persisté et digéré. Rien n'est promu en règle ou en compétence sans preuve.

## Doctrine et état

| Chemin | Rôle |
| --- | --- |
| `AGENTS.md` | Segment doctrinal géré par AEF (ne pas éditer à la main) |
| `CLAUDE.md`, `GEMINI.md` | Sonnettes de porte, pas de la doctrine |
| `.agent/core/*.md` | Constitution, autonomie, apprentissage, niveaux, scoring |
| `.agent/records/` | Faits déclarés, digérés `sha256:` |
| `.agent/knowledge/knowledge.json` | signaux → observations → hypothèses |
| `.agent/state/competencies.json` | compétences locales (L1, XP/Trust à zéro) |
| `.agent/integrations/registry.json` | inventaire connecteurs (sans autorité) |
| `inputs/` | Documents d'entrée (record, ingest, déclaration, connecteurs) |

## Boucle d'évolution réellement outillée en 2.0.0

1. `aef record` — persiste un fait déclaré et calcule son digest.
2. `aef ingest` — dérive **signaux + observations + hypothèse candidate** depuis
   des événements citant le record. Ne crée jamais règle ni principe.
3. `aef competency declare` — naissance d'une compétence L1 sur décision humaine
   explicite, avec record cité.
4. `aef discover` — enregistre l'inventaire des connecteurs, sans autorité.
5. `aef consolidate` — révise le cycle de vie de règles **existantes**
   (keep/specialize/supersede/retire).
6. `aef evaluate` — listings et décisions humaines de promotion (niveau max +1).

> Limite assumée : la promotion hypothèse → règle → principe n'a **pas** de
> commande CLI en 2.0.0. `ingest` s'arrête volontairement à l'hypothèse
> candidate ; la porte d'évidence existe dans le code mais n'est pas exposée.
> Ne pas contourner en éditant `.agent/knowledge/knowledge.json` à la main.

## État semé

- Record : `adv-2026-12-01-pypi-typosquat-pin-hashes`
  (`sha256:d64cc8d679f16e8b5611b6e08a846abd9a20e8b0aefce04b17b9e1c9ddf0d674`).
- 3 signaux, 3 observations, 1 hypothèse candidate : `hypothesis:pin-with-hashes`.
- Compétence `dependency-hygiene` en L1 (supervisée, Trust `null`, 0 XP).
- 3 connecteurs R0 réversibles : `osv-dev`, `pypi-json-api`, `github-advisories`.

## Vérifier

```sh
aef audit
aef --json evaluate --list
```

Ne pas committer `.agent/` sans décision explicite.
