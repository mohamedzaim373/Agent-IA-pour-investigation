"""Emplacements de la base de connaissances (surchargeables par variables d'environnement)."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE_DIR = Path(os.getenv("KB_DIR", ROOT / "knowledge"))
RAW_DIR = Path(os.getenv("KB_RAW_DIR", KNOWLEDGE_DIR / "raw"))          # sources téléchargées (non versionnées)
CORPUS_DIR = Path(os.getenv("KB_CORPUS_DIR", KNOWLEDGE_DIR / "corpus"))  # documents normalisés (versionnés)
TI_DIR = Path(os.getenv("KB_TI_DIR", KNOWLEDGE_DIR / "ti"))              # instantanés KEV / NVD (versionnés)
PLAYBOOKS_DIR = KNOWLEDGE_DIR / "playbooks"
LAB_RULES = ROOT / "lab" / "wazuh" / "local_rules.xml"
