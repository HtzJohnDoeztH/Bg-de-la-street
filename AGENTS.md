<!-- AEF:AGENTS:BEGIN version="1.0.0" -->
# AEF Agent Guidance

Read and follow the project doctrine files:

- `.agent/core/constitution.md`
- `.agent/core/autonomy.md`
- `.agent/core/learning.md`
- `.agent/core/levels.md`
- `.agent/core/scoring.md`

Python runtime for this project: see `docs/runtime.md`. Prefer `aef doctor` before AEF transitions. Use `aef record` only when the operator asks to declare facts.

This file is guidance only. It is not permission, authority, or technical enforcement.
<!-- AEF:AGENTS:END -->

## Projet — mémo de reprise (hors bloc géré par AEF)

**Identité** : « Bg de la street » = agent OSINT progressif gouverné par AEF 2.0.0 (L1→L5).
**But** : collecter des preuves OSINT publiques (R0), les versionner, apprendre par signaux, et ne gagner en autonomie que par des promotions signées par l'humain.

**État au 2026-12-03** : niveau L1, 0 XP, 0 cas, trust null ; 3 records ; 11 signaux / 11 observations / 5 hypothèses (4 validées) ; 4 règles ; 6 connecteurs R0 ; P0+P1+P2+P3+P4 livrés (garde-fous, driver, connecteurs + pipeline évidence, banc offline, connecteurs domaine/profil et dérivation de règles), P5–P6 à faire.

**Commandes**
- `./tools/ci.sh` : tests + secret scan + `aef audit` + `aef doctor`
- `python3 tools/train.py --task <json> [--reward N] [--dry-run]`
- `python3 tools/decide.py [--prepare|--list]` puis `python3 tools/approve.py approvals/pending.json` (humain) puis `aef evaluate --decisions approvals/aef-evaluate.json`
- `python3 tools/preflight.py --kind domain --target <domaine> --risk <R0..R4>`
- `python3 tools/connectors.py list` ; `python3 tools/connectors.py run --connector <id> (--package <nom> [--version V] | --domain <domaine> [--record-type A] | --username <login>) [--dry-run] [--draft-record --context TXT]`
- `python3 tools/bench.py [--case <id>] [--list] [--json]` (offline, fixtures déterministes)
- `python3 tools/learn.py status [--json]` ; `python3 tools/learn.py derive-rules (--all|--hypothesis ID) [--dry-run] [--json]`
- `python3 tools/evidence.py list|show <id>|verify|draft-record <id> --context TXT`
- `python3 tools/secret_scan.py --all`

**Invariants**
- Données publiques uniquement (`policy/scope.json`, R0) ; toute hausse de risque exige une autorisation signée avec `expires_at`.
- L'agent ne signe jamais une promotion et ne remplit jamais un bloc `approval` ; seul l'utilisateur tape `approve` (ou `--yes` dans un sandbox jetable).
- `vendor/mrholmes/` (submodule Lucksi/Mr.Holmes, GPLv3) = corpus tiers en lecture seule ; jamais installé/exécuté ; usage éventuel en P6 uniquement via adaptateurs et décision signée (voir `docs/mrholmes-integration.md`).
- `.agent/records/` est append-only ; l'état passe par les outils, pas par édition manuelle.
- Le lock AEF est un `flock` : la présence du fichier ne bloque rien, `tools/workspace_lock.py` sonde le verrou réel.
- `evidence/` est content-addressed : l'id commite connecteur/capacité/requête/payload, jamais l'horodatage ; rejouer = `NO_CHANGE`, bytes divergents = conflit.
- Les connecteurs n'exécutent jamais `aef record` : ils écrivent un brouillon sous `inputs/` que l'opérateur soumet.
- Le banc `tools/bench.py` est strictement offline : fixtures JSON sous `bench/fixtures/`, aucun accès réseau, un dossier temporaire par cas.

**Suite** : P5 calibration ; P6 extension OSINT email/téléphone (+ compléments username), après P5, en réutilisant le banc et l'interface connecteur de P3, puis adaptateurs Mr.Holmes R0 (hors port scanner/install/Tor/PHP) selon `docs/mrholmes-integration.md`.

**Règles actives** : `rule:active-scan-authorization-gate`, `rule:secrets-in-worktree`, `rule:unhashed-root-install`, `rule:vendor-as-read-only-corpus` ; `hypothesis:pin-with-hashes` reste candidate (0 confirmation, pas de validation humaine).
