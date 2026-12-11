"""
Chapitre 2 : Analyse des données de sécurité avec pandas
Objectif : Extraire et agréger des journaux d'authentification SSH pour détecter des anomalies (ex: force brute).
Etudiant : Idoumou - Master 1 Cybersécurité
"""

import re
import pandas as pd
from pathlib import Path

# ==============================================================================
# 1. GÉNÉRATION DE DONNÉES SYNTHÉTIQUES (Pour la reproductibilité du projet)
# ==============================================================================
def generer_fake_auth_log(filepath: str):
    """Génère un fichier auth.log fictif contenant un scénario d'attaque par force brute."""
    lignes_normales = [
        "Nov 03 10:00:01 serveur sshd[1234]: Accepted password for admin from 192.168.1.10 port 54321 ssh2",
        "Nov 03 10:15:22 serveur sshd[1235]: Accepted password for user1 from 192.168.1.15 port 54322 ssh2",
    ]
    # Scénario d'attaque : 25 tentatives échouées en moins de 5 minutes depuis la même IP
    lignes_attaque = [
        f"Nov 03 10:30:{i:02d} serveur sshd[1300]: Failed password for invalid user root from 203.0.113.42 port 4000{i} ssh2"
        for i in range(25)
    ]
    
    with open(filepath, "w", encoding="utf-8") as f:
        for ligne in lignes_normales + lignes_attaque:
            f.write(ligne + "\n")
    print(f"[+] Jeu de données généré : {filepath}")

# ==============================================================================
# 2. EXTRACTION ET ANALYSE AVEC PANDAS (Programme 2.1 du polycopié)
# ==============================================================================
def analyser_logs(filepath: str):
    """Parse le fichier log, extrait les échecs, et agrège par IP et fenêtre de 5 min."""
    
    # Expression régulière nommée pour extraire timestamp, utilisateur et IP
    motif = re.compile(
        r"^(?P<ts>\w{3}\s+\d+[\d:]{8})\S+ sshd\[\d+\]:"
        r"Failed password for (invalid user)? (?P<user>\S+)"
        r" from (?P<ip>[\d.]+) port \d+"
    )
    
    print("\n[+] Début de l'analyse des journaux...")
    
    # Lecture et filtrage des lignes correspondant au motif d'échec
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        # Utilisation de l'opateur morse (:=) pour assigner et tester en une ligne
        echecs = pd.DataFrame([m.groupdict() for ligne in f if (m := motif.search(ligne))])
    
    if echecs.empty:
        print("[-] Aucun échec d'authentification trouvé.")
        return
    
    # Conversion de la colonne timestamp en objet datetime de pandas
    # On préfixe avec "2026" pour correspondre à l'année universitaire du cours
    echecs["ts"] = pd.to_datetime("2026 " + echecs["ts"], format="%Y %b %d %H:%M:%S")
    
    # Agrégation : on fixe l'index sur le temps, on groupe par IP, et on compte les occurrences par fenêtre de 5 min
    agregation = (
        echecs.set_index("ts")
        .groupby("ip")
        .resample("5min")
        .size()
        .rename("nb_echecs")
        .reset_index()
    )
    
    # Règle de détection simple (Référence du Chapitre 1) : >= 20 échecs en 5 min
    seuil_alerte = 20
    suspects = agregation[agregation["nb_echecs"] >= seuil_alerte]
    
    print("\n[+] Résultat de l'agrégation (toutes les fenêtres de 5 min) :")
    print(agregation.to_string(index=False))
    
    print(f"\n[!] ALERTES DÉTECTÉES (>= {seuil_alerte} échecs en 5 min) :")
    if not suspects.empty:
        # Trier par nombre d'échecs décroissant pour prioriser l'analyse
        print(suspects.sort_values("nb_echecs", ascending=False).to_string(index=False))
    else:
        print("Aucune activité suspecte détectée selon le seuil défini.")

# ==============================================================================
# 3. POINT D'ENTRÉE DU SCRIPT
# ==============================================================================
if __name__ == "__main__":
    # Chemin relatif pour le fichier de données
    DATA_DIR = Path("data/raw")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_FILE = DATA_DIR / "auth_test.log"
    
    # Étape 1 : Créer les données
    generer_fake_auth_log(LOG_FILE)
    
    # Étape 2 : Analyser les données
    analyser_logs(LOG_FILE)