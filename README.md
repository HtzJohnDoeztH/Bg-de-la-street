# Bg de la street

Un agent OSINT progressif, gouverné par **AEF 2.0.0**.

Le projet explore une idée simple : un agent peut devenir de plus en plus autonome, mais uniquement dans les limites de ce qu'il a prouvé, de ce qu'il a documenté et de ce qu'un humain a explicitement validé.

## Le projet

« Bg de la street » collecte et relie des informations publiques dans un cadre défensif : comprendre une présence publique, vérifier une exposition ou documenter un signal de risque. L'agent travaille sur des sources accessibles publiquement, sans contournement ni collecte intrusive.

Chaque constat important doit pouvoir être relié à une preuve conservée, datée et rejouable. L'objectif n'est pas de produire une réponse impressionnante, mais une réponse vérifiable.

## Pourquoi AEF ?

AEF apporte à l'agent ce qu'un simple prompt ne peut pas garantir : un cadre de gouvernance et d'apprentissage.

Il sépare notamment :

- **la capacité** — ce que l'agent sait faire ;
- **l'autorisation** — ce qu'il est réellement permis de faire ;
- **la maturité** — ce qu'il a démontré dans un domaine précis ;
- **la confiance** — la solidité de son historique évalué.

Cette séparation évite une erreur fréquente : croire qu'un agent doit devenir plus libre simplement parce qu'il devient plus performant. Dans AEF, une nouvelle compétence commence au niveau le plus bas, avec un historique vide. L'autonomie se gagne par des résultats évalués, des preuves durables et des promotions signées par un humain.

AEF impose aussi des garanties opérationnelles utiles :

- une action bloquée ne laisse pas de modification partielle ;
- une même décision rejouée ne duplique pas les enregistrements ;
- une erreur significative récente peut freiner une promotion ;
- l'autonomie acquise dans un domaine ne se transfère pas automatiquement à un autre ;
- les politiques et les contrôles de risque priment toujours sur le niveau ou l'historique.

## Une autonomie qui se prouve

Le projet suit une progression en cinq niveaux, de **L1 supervisé** à **L5**. Le niveau global ne suffit jamais : la compétence locale et la confiance associée restent déterminantes.

L'agent peut recommander une promotion, mais il ne peut pas se promouvoir lui-même. La décision finale reste humaine, explicite et traçable.

## Apprendre sans se raconter d'histoires

Les connaissances du projet suivent un cycle volontairement prudent :

**signal → observation → hypothèse → règle → principe**

Une intuition isolée ne devient pas une règle. Une observation ne suffit pas à généraliser. Une hypothèse doit conserver ses preuves et satisfaire un seuil de validation avant de produire une règle. Les principes, eux, restent soumis à une approbation humaine.

Cette lenteur est une fonctionnalité, pas un défaut : elle empêche l'agent de transformer une coïncidence en certitude.

## Ce que le projet sait déjà faire

À ce stade, le socle couvre :

- la collecte de données publiques dans un périmètre défini ;
- la conservation de preuves avec identité de contenu et vérification d'intégrité ;
- la production de brouillons de constats soumis à validation ;
- un banc de test hors ligne pour comparer les comportements sans accès réseau ;
- l'enregistrement de tâches et de leur issue ;
- la dérivation de règles à partir d'hypothèses déjà validées ;
- la traçabilité des décisions, des erreurs et des promotions.

Le projet reste volontairement à un niveau supervisé. Les extensions prévues concernent l'élargissement progressif du périmètre OSINT et la calibration de la difficulté des tâches, sans jamais court-circuiter les contrôles existants.

## Principes

- Données publiques uniquement.
- Toute hausse de risque exige une autorisation explicite.
- L'agent ne signe jamais sa propre promotion.
- Les preuves et les décisions importantes sont conservées.
- Les erreurs doivent être visibles, pas effacées.
- Une capacité technique n'est jamais une permission.
- L'humain garde la main sur les transitions sensibles.

## En résumé

« Bg de la street » n'est pas seulement un agent qui collecte des informations. C'est un agent qui apprend à mériter sa marge de manœuvre, preuve après preuve, sous le contrôle d'AEF et d'un opérateur humain.
