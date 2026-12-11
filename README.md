# Data Science et IA pour la Cybersécurité — Implémentation des Chapitres 1 à 3

## 🎓 Contexte Académique
Ce dépôt contient l'implémentation pratique des concepts abordés dans les trois premiers chapitres du module **Data Science et Intelligence Artificielle** du Master 1 Cybersécurité, dispensé par le **Dr. Mohamed Mahmoud EL BENANY** à la Faculté des Sciences et Techniques de l'Université de Nouakchott (Année 2026-2027).

## 🎯 Objectifs du Projet
Mettre en pratique la chaîne de valeur de la donnée en sécurité :
1. **Chapitre 2** : Extraction et agrégation de journaux de sécurité (`auth.log`) avec `pandas` et expressions régulières.
2. **Chapitre 3** : Ingénierie des attributs, calcul de l'entropie de Shannon pour la détection de noms de domaine générés par algorithme (DGA).

### 💡 Note sur l'Ingénierie des Attributs (Chapitre 3)
Lors de l'implémentation, un paradoxe a été identifié : un seuil d'entropie fixe (ex: 3.5) génère des faux positifs sur les domaines légitimes longs (ex: `stackoverflow.com`, entropie 3.55) et des faux négatifs sur les DGA courts (ex: `xkqzvbrtw.net`, entropie max 3.17 pour 9 caractères). 
La solution implémentée utilise une **règle de détection combinée** : un domaine est flaggé comme suspect si son entropie est élevée **ET** que sa proportion de voyelles est anormalement basse (< 15 %). Cela illustre le principe de corrélation de signaux faibles, fondamental dans les systèmes NDR/EDR modernes.



## 🛠️ Installation et Exécution

### Prérequis
- Python 3.10 ou supérieur
- Git

### Installation
```bash
# Cloner le dépôt
git clone https://github.com/idoumoumalick/ds-cybersec-idoumou.git
cd ds-cybersec-idoumou

# Créer un environnement virtuel (recommandé)
python -m venv venv
source venv/bin/activate  # Sur Linux/Mac
# venv\Scripts\activate   # Sur Windows

# Installer les dépendances
pip install -r requirements.txt