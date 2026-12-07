# Mini-SOC Log Analyzer

**Outil d'analyse de journaux d'authentification SSH, de détection d'activités suspectes et de génération d'alertes de sécurité.**

![Python](https://img.shields.io/badge/Python-3.x-blue)
![Streamlit](https://img.shields.io/badge/Interface-Streamlit-FF4B4B)
![Statut](https://img.shields.io/badge/Projet-Terminé-success)

## Présentation du projet

Mini-SOC Log Analyzer est un projet de cybersécurité développé en Python dans le but de simuler certaines fonctionnalités d'un SOC (Security Operations Center).

L'application analyse des journaux d'authentification SSH afin d'identifier des comportements suspects, de détecter certaines tentatives d'attaque et de générer des alertes de sécurité.

Les résultats sont ensuite présentés dans un tableau de bord interactif développé avec Streamlit.

Ce projet permet de mettre en pratique plusieurs notions fondamentales de la cybersécurité : analyse de logs, détection de menaces, gestion des alertes et supervision de la sécurité.

## Fonctionnalités principales

- **Analyse des journaux (Log Parsing) :** extraction des événements d'authentification à partir de fichiers de logs.
- **Détection des attaques Brute Force :** identification de tentatives répétées de connexion échouées.
- **Détection des connexions suspectes :** identification d'une connexion réussie après plusieurs échecs d'authentification.
- **Gestion des alertes :** génération et classification des alertes selon leur niveau de gravité.
- **Exportation des rapports :** génération de rapports aux formats JSON et CSV.
- **Tableau de bord interactif :** visualisation des événements, des alertes et des adresses IP suspectes.
- **Tests automatisés :** vérification du fonctionnement des règles de détection avec unittest.

## Règles de détection

Le projet intègre actuellement deux règles principales :

| Règle | Description | Gravité |
|---|---|---|
| SSH Brute Force | Détection de tentatives répétées de connexion échouées | Élevée |
| Suspicious Login | Connexion réussie après plusieurs tentatives échouées | Moyenne |

Ces règles reposent sur des seuils prédéfinis. Une alerte constitue un indicateur d'activité suspecte et ne prouve pas, à elle seule, qu'un compte a été compromis.

## Technologies utilisées

- **Python :** développement de la logique de traitement et de détection.
- **Streamlit :** création du tableau de bord interactif.
- **Unittest :** réalisation des tests automatisés.
- **JSON :** stockage et exportation des alertes.
- **CSV :** exportation des rapports.
- **Git et GitHub :** gestion des versions et hébergement du projet.

## Architecture du projet

```text
mini-soc-log-analyzer/
│
├── app.py
│
├── data/
│   └── sample_auth.log
│
├── reports/
│   ├── alerts.json
│   └── alerts.csv
│
├── src/
│   ├── log_parser.py
│   ├── detection.py
│   ├── alert_manager.py
│   └── main.py
│
├── tests/
│   └── test_detection.py
│
├── screenshots/
│   ├── Authentification_Alertes.png
│   ├── dashboard_home.png
│   ├── dashboard_overview.png
│   ├── Incidents_detectés.png
│   └── testes.png
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

### 1. Cloner le dépôt

```bash
git clone https://github.com/chelabiines/mini-soc-log-analyzer.git
cd mini-soc-log-analyzer
```

### 2. Créer un environnement virtuel

```bash
python -m venv .venv
```

Activer l'environnement :

**Windows :**
```powershell
.venv\Scripts\Activate.ps1
```

**Linux / macOS :**
```bash
source .venv/bin/activate
```

### 3. Installer les dépendances

```bash
pip install -r requirements.txt
```

## Exécution du projet

### Lancer le moteur de détection

```bash
python src/main.py
```

### Lancer le tableau de bord

```bash
python -m streamlit run app.py
```

Le tableau de bord sera accessible à l'adresse :

```text
http://localhost:8501
```

## Tests automatisés

Pour exécuter les tests :

```bash
python -m unittest discover -s tests -v
```

Les tests vérifient notamment :

- La détection d'une attaque Brute Force.
- L'absence de détection lorsque le seuil n'est pas atteint.
- La détection d'une connexion suspecte.
- L'absence de détection lorsqu'il n'y a pas suffisamment de tentatives échouées.

**Résultat obtenu : 4 tests réussis sur 4.**

## Aperçu du tableau de bord

### Écran d'accueil
![Écran d'accueil](screenshots/dashboard_home.png)

### Vue générale
![Vue générale](screenshots/dashboard_overview.png)

### Activité et répartition des alertes
![Activité et alertes](screenshots/Authentification_Alertes.png)

### Incidents détectés
![Incidents](screenshots/Incidents_detectés.png)

### Tests automatisés
![Tests](screenshots/testes.png)


## Limites du projet

- Le projet se concentre actuellement sur les journaux d'authentification SSH.
- La détection repose sur des règles prédéfinies.
- Les données utilisées sont des données de démonstration.
- Cette application est un prototype pédagogique et ne constitue pas une solution SIEM prête pour un environnement de production.

## Améliorations envisageables

- Prise en charge de nouveaux formats de journaux.
- Ajout de nouvelles règles de détection.
- Amélioration du filtrage et de l'investigation des incidents.
- Surveillance des journaux en temps réel.
- Enrichissement des tests automatisés.

## Auteur

**CHELABI Ines**

Étudiante en informatique | Intéressée par la cybersécurité et l'analyse SOC.

GitHub : https://github.com/chelabiines

---

*Projet réalisé dans le cadre de l'apprentissage de la cybersécurité, de l'analyse des journaux et de la détection des menaces.*