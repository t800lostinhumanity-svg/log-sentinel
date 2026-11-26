# Rapport Log Sentinel

_Généré le 26/11/2026 à 13:15_

## Vue d'ensemble

| Indicateur | Valeur |
|---|---|
| Événements pare-feu | 585 |
| Paquets bloqués | 185 |
| Événements SSH | 60 |
| Échecs SSH | 54 |
| Connexions SSH réussies | 6 |
| Période | 2026-11-26T09:00:18 → 2026-11-26T11:59:55 |
| Ports les plus visés | 22 (22), 445 (19), 3389 (13), 23 (9), 9762 (1) |

## Détections (3)

### 1. 🔴 CRITIQUE · ssh_bruteforce_success · `192.0.2.77`

**Constat :** 14 échecs SSH puis connexion RÉUSSIE au compte « backup » sur srv-backup

**Action recommandée :** Considérer le compte comme compromis : couper la session, changer le mot de passe, vérifier les connexions et les modifications récentes, isoler la machine si besoin.

<details><summary>Éléments de preuve</summary>

```json
{
  "failed_attempts": 14,
  "users_tried": [
    "backup"
  ],
  "accepted_user": "backup",
  "accepted_at": "2026-11-26T11:07:38",
  "host": "srv-backup"
}
```
</details>

### 2. 🟠 ÉLEVÉE · ssh_bruteforce · `198.51.100.23`

**Constat :** 40 échecs SSH (pic de 40 en 10 min), 7 comptes essayés

**Action recommandée :** Désactiver l'authentification SSH par mot de passe (clés uniquement), activer fail2ban et ne pas exposer SSH sur Internet.

<details><summary>Éléments de preuve</summary>

```json
{
  "failed_attempts": 40,
  "peak_in_window": 40,
  "users_tried": [
    "admin",
    "git",
    "oracle",
    "pi",
    "postgres",
    "test",
    "ubuntu"
  ],
  "last_attempt": "2026-11-26T10:14:33"
}
```
</details>

### 3. 🟠 ÉLEVÉE · port_scan · `203.0.113.45`

**Constat :** 125 ports différents sondés en moins de 5 min

**Action recommandée :** Vérifier qu'aucun port sondé n'est ouvert vers l'extérieur ; bloquer la source sur le WAN (alias pfBlockerNG ou règle dédiée).

<details><summary>Éléments de preuve</summary>

```json
{
  "ports_sample": [
    22,
    50,
    57,
    80,
    257,
    357,
    373,
    443,
    445,
    520,
    528,
    551,
    725,
    743,
    798,
    912,
    925,
    946,
    988,
    1012
  ],
  "targets": [
    "203.0.113.10"
  ],
  "first_seen": "2026-11-26T09:37:00",
  "last_seen": "2026-11-26T09:39:04"
}
```
</details>

## Analyse IA

_Non exécutée : option --ai non utilisée._
