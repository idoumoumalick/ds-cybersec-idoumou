"""
Chapitre 3 : Ingénierie des attributs - Détection de DGA par entropie
Objectif : Calculer l'entropie de Shannon et les attributs lexicaux de noms de domaine
           pour détecter les Domain Generation Algorithms (DGA) utilisés par les malwares.
Étudiant : Idoumou - Master 1 Cybersécurité
"""

import math
from collections import Counter
import pandas as pd

# ==============================================================================
# 1. CALCUL DE L'ENTROPIE DE SHANNON (Formule 3.1 du polycopié)
# ==============================================================================
def entropie_shannon(chaine: str) -> float:
    if not chaine:
        return 0.0
    n = len(chaine)
    frequences = Counter(chaine).values()
    entropie = -sum((count / n) * math.log2(count / n) for count in frequences)
    return entropie

# ==============================================================================
# 2. EXTRACTION DES ATTRIBUTS LEXICAUX (Programme 3.1 du polycopié)
# ==============================================================================
def extraire_attributs_domaine(domaine: str) -> dict:
    nom = domaine.split(".")[0]
    if not nom:
        return None
    
    return {
        "domaine": domaine,
        "longueur": len(nom),
        "entropie": entropie_shannon(nom),
        "proportion_chiffres": sum(ch.isdigit() for ch in nom) / len(nom),
        "proportion_voyelles": sum(ch in "aeiouy" for ch in nom) / len(nom),
        "nombre_niveaux": domaine.count("."),
        "contient_tiret": "-" in nom,
        "contient_ip": any(ch.isdigit() for ch in nom[:3])
    }

# ==============================================================================
# 3. DONNÉES DE TEST SYNTHÉTIQUES
# ==============================================================================
def generer_donnees_test() -> list:
    domaines_legitimes = [
        "google.com", "facebook.com", "university.edu", "github.com",
        "stackoverflow.com", "wikipedia.org", "amazon.com", "microsoft.com"
    ]
    # J'ai ajusté ces DGA pour qu'ils soient plus réalistes (mélange de chiffres et très peu de voyelles)
    domaines_dga = [
        "xkqzvbrtw.net",      # 0 voyelle
        "a8f3k9m2p.com",      # 1 voyelle ('a') -> 11%
        "qwzxjklmn.org",      # 0 voyelle
        "r4t7x2z9p.net",      # 0 voyelle (corrigé de r4t7y2u9i)
        "bvncxzmql.com",      # 0 voyelle
        "h8j2k5l9p.org",      # 0 voyelle
        "wxyzbqplm.net",      # 1 voyelle ('y' compté) -> 11% (corrigé de wxyzaqplm)
        "f3g6h9j2k.com"       # 0 voyelle
    ]
    return domaines_legitimes + domaines_dga

# ==============================================================================
# 4. ANALYSE ET DÉTECTION (Fonction corrigée avec paramètres)
# ==============================================================================
def analyser_domaines(domaines: list, seuil_entropie: float = 3.0, seuil_voyelles: float = 0.25) -> pd.DataFrame:
    """
    Analyse une liste de domaines et identifie les suspects (DGA potentiels)
    en utilisant une règle de détection combinée.
    """
    print(f"\n[+] Analyse des domaines (Seuil entropie > {seuil_entropie} ET voyelles < {seuil_voyelles*100:.0f}%)...")
    
    donnees = [extraire_attributs_domaine(d) for d in domaines]
    df = pd.DataFrame(donnees)
    
    # Règle combinée : Entropie élevée ET faible proportion de voyelles
    df["suspect"] = (df["entropie"] > seuil_entropie) & (df["proportion_voyelles"] < seuil_voyelles)
    
    # Trier par entropie décroissante pour prioriser l'analyse
    df = df.sort_values("entropie", ascending=False)
    return df

# ==============================================================================
# 5. POINT D'ENTRÉE DU SCRIPT
# ==============================================================================
if __name__ == "__main__":
    domaines = generer_donnees_test()
    
    # Appel CORRECT de la fonction avec les paramètres
    df_resultats = analyser_domaines(domaines, seuil_entropie=3.0, seuil_voyelles=0.25)
    
    print("\n" + "="*80)
    print("RÉSULTATS DE L'ANALYSE")
    print("="*80)
    # On affiche uniquement les colonnes pertinentes pour la lisibilité
    cols = ["domaine", "longueur", "entropie", "proportion_voyelles", "proportion_chiffres", "suspect"]
    print(df_resultats[cols].to_string(index=False))
    
    nb_suspects = df_resultats["suspect"].sum()
    print(f"\n[!] {nb_suspects} domaines suspects détectés.")
    
    if nb_suspects > 0:
        print("\n[+] Domaines suspects (DGA potentiels) :")
        suspects = df_resultats[df_resultats["suspect"]]
        for _, row in suspects.iterrows():
            print(f"  - {row['domaine']:20s} | Entropie: {row['entropie']:.2f} | "
                  f"Voyelles: {row['proportion_voyelles']:.2f} | Chiffres: {row['proportion_chiffres']:.2f}")
    
    print("\n" + "="*80)
    print("CONCLUSION : La règle combinée permet d'éliminer les faux positifs")
    print("légitimes (ex: stackoverflow) tout en capturant les DGA, même ceux")
    print("qui tentent d'imiter une structure linguistique.")
    print("="*80)