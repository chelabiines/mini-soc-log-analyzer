
from datetime import datetime
import json
import tempfile
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.alert_manager import save_alerts_csv, save_alerts_json
from src.detection import detect_brute_force, detect_suspicious_login
from src.log_parser import parse_log_file


# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)

SEVERITY_COLORS = {
    "High": "#EF4444",
    "Medium": "#F59E0B",
    "Low": "#22C55E",
}

SEVERITY_TRANSLATIONS = {
    "High": "Élevée",
    "Medium": "Moyenne",
    "Low": "Faible",
}

STATUS_TRANSLATIONS = {
    "Accepted": "Réussies",
    "Failed": "Échouées",
}

ALERT_COLUMNS = [
    "type",
    "source_ip",
    "severity",
    "failed_attempts",
    "timestamp",
    "description",
]

st.set_page_config(
    page_title="Mini-SOC | Tableau de bord",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Détection du thème Streamlit
theme_base = st.get_option("theme.base") or "light"

plotly_template = (
    "plotly_dark" if theme_base == "dark"
    else "plotly_white"
)


# =====================================================
# STYLE ADAPTATIF CLAIR / SOMBRE
# =====================================================

st.markdown(
    """
    <style>
        .block-container {
            padding-top: 2rem;
            padding-bottom: 2rem;
        }

        h1 {
            font-size: 2.15rem !important;
            font-weight: 700 !important;
            margin-bottom: 0.25rem !important;
        }

        .subtitle {
            color: var(--text-color);
            opacity: 0.65;
            font-size: 1rem;
            margin-bottom: 1rem;
        }

        /* Cartes des statistiques */
        div[data-testid="stMetric"] {
            background-color: var(--secondary-background-color);
            border: 1px solid var(--border-color);
            padding: 16px 20px;
            border-radius: 12px;
        }

        div[data-testid="stMetricLabel"] {
            color: var(--text-color);
            opacity: 0.75;
            font-size: 0.9rem;
        }

        div[data-testid="stMetricValue"] {
            font-weight: 700;
            font-size: 1.75rem;
        }

        /* Écran d'accueil */
        .welcome-box {
            background-color: var(--secondary-background-color);
            color: var(--text-color);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            padding: 40px 30px;
            text-align: center;
            margin-top: 25px;
            margin-bottom: 30px;
        }

        .welcome-box h2 {
            color: var(--text-color);
            margin-bottom: 12px;
        }

        .welcome-box p {
            color: var(--text-color);
            opacity: 0.75;
            font-size: 1rem;
            margin-bottom: 0;
        }

        .welcome-icon {
            font-size: 3rem;
            margin-bottom: 12px;
        }

        .footer {
            color: var(--text-color);
            opacity: 0.55;
            text-align: center;
            font-size: 0.85rem;
            padding-top: 1.5rem;
        }

        /* Cartes de présentation */
        .feature-card {
            background-color: var(--secondary-background-color);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 20px;
            min-height: 145px;
        }

        .feature-card h3 {
            color: var(--text-color);
            font-size: 1.1rem;
            margin-bottom: 10px;
        }

        .feature-card p {
            color: var(--text-color);
            opacity: 0.7;
            font-size: 0.9rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


# =====================================================
# ANALYSE DES LOGS
# =====================================================

@st.cache_data(show_spinner="Analyse des journaux en cours...")
def load_soc_data(file_bytes: bytes):

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".log",
            delete=False
        ) as temp:

            temp.write(file_bytes)
            temp_path = Path(temp.name)

        events = parse_log_file(str(temp_path))

        brute_force = detect_brute_force(events)
        suspicious = detect_suspicious_login(events)

        alerts = brute_force + suspicious

        return events, alerts

    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


# =====================================================
# SAUVEGARDE DES RAPPORTS
# =====================================================

def sync_report_files(alerts: list[dict]):

    serialized = json.dumps(
        alerts,
        indent=4,
        sort_keys=True,
        default=str
    )

    if st.session_state.get("last_alerts_signature") != serialized:

        save_alerts_json(
            alerts,
            str(REPORT_DIR / "alerts.json")
        )

        save_alerts_csv(
            alerts,
            str(REPORT_DIR / "alerts.csv")
        )

        st.session_state["last_alerts_signature"] = serialized


# =====================================================
# COULEURS DES NIVEAUX DE SÉVÉRITÉ
# =====================================================

def style_severity(val: str):

    colors = {
        "Élevée": "#EF4444",
        "Moyenne": "#F59E0B",
        "Faible": "#22C55E",
    }

    color = colors.get(val, "#9CA3AF")

    return f"color: {color}; font-weight: 700;"


# =====================================================
# GESTION DE LA RÉINITIALISATION
# =====================================================

if "uploader_version" not in st.session_state:
    st.session_state["uploader_version"] = 0

if st.session_state.pop("clear_upload_requested", False):
    st.session_state["uploader_version"] += 1
    st.session_state.pop("last_alerts_signature", None)


# =====================================================
# BARRE LATÉRALE
# =====================================================

with st.sidebar:

    st.header(" Paramètres du SOC")

    st.caption(
        "Importez un fichier de journaux d'authentification "
        "pour commencer l'analyse."
    )

    uploaded_log = st.file_uploader(
        "Importer un fichier de logs",
        type=["log", "txt"],
        help="Formats acceptés : .log et .txt",
        key=f"log_uploader_{st.session_state['uploader_version']}",
    )

    if uploaded_log is not None:

        if st.button(
            "Réinitialiser l'analyse",
            use_container_width=True
        ):

            st.session_state["clear_upload_requested"] = True
            st.rerun()


# =====================================================
# EN-TÊTE
# =====================================================

st.title(" Mini-SOC Dashboard")

st.markdown(
    '<p class="subtitle">Surveillance de sécurité et détection des menaces</p>',
    unsafe_allow_html=True
)

st.divider()


# =====================================================
# ÉCRAN D'ACCUEIL
# =====================================================

if uploaded_log is None:

    st.markdown(
        """
        <div class="welcome-box">
            <h2>Bienvenue sur mon premier Mini-SOC</h2>
            <p>
                Importez un fichier de journaux d'authentification
                pour commencer à surveiller les activités
                et détecter les comportements suspects.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.subheader("Comment fonctionne l'application ?")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown(
            """
            <div class="feature-card">
                <h3> Importer</h3>
                <p>
                    Importez un fichier de logs au format
                    .log ou .txt.
                </p>
            </div>
            """,
            unsafe_allow_html=True
        )

    with col2:
        st.markdown(
            """
            <div class="feature-card">
                <h3> Analyser</h3>
                <p>
                    Analysez les événements d'authentification
                    et détectez les activités suspectes.
                </p>
            </div>
            """,
            unsafe_allow_html=True
        )

    with col3:
        st.markdown(
            """
            <div class="feature-card">
                <h3> Surveiller</h3>
                <p>
                    Visualisez les alertes de sécurité,
                    les statistiques et les incidents.
                </p>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.divider()

    st.info(
        " Sélectionnez un fichier de logs dans le menu "
        "latéral pour lancer l'analyse."
    )

    st.markdown(
        """
        <div class="footer">
            Mini-SOC Log Analyzer | Python • Streamlit • Plotly
        </div>
        """,
        unsafe_allow_html=True
    )

    st.stop()


# =====================================================
# CHARGEMENT DU FICHIER IMPORTÉ
# =====================================================

file_bytes = uploaded_log.getvalue()

if not file_bytes:

    st.warning("Le fichier importé est vide.")
    st.stop()

source_label = uploaded_log.name

try:

    events, alerts = load_soc_data(file_bytes)

except Exception as error:

    st.error(f"Impossible d'analyser le fichier : {error}")
    st.stop()


if not events:

    st.warning(
        "Aucun événement d'authentification n'a été trouvé "
        "dans ce fichier. Vérifiez son format."
    )
    st.stop()


# =====================================================
# SAUVEGARDE DES RAPPORTS
# =====================================================

sync_report_files(alerts)


# =====================================================
# PRÉPARATION DES DONNÉES
# =====================================================

events_df = pd.DataFrame(events)

alerts_df = (
    pd.DataFrame(alerts)
    if alerts
    else pd.DataFrame(columns=ALERT_COLUMNS)
)

for col in ALERT_COLUMNS:

    if col not in alerts_df.columns:
        alerts_df[col] = pd.Series(dtype="object")

alerts_df = alerts_df[ALERT_COLUMNS]


# =====================================================
# FILTRES D'INCIDENTS
# =====================================================

with st.sidebar:

    st.divider()

    st.subheader(" Filtres des incidents")

    available_severities = sorted(
        alerts_df["severity"].dropna().unique().tolist()
    )

    selected_severities = st.multiselect(
        "Niveau de gravité",
        options=available_severities,
        default=available_severities,
        format_func=lambda x: SEVERITY_TRANSLATIONS.get(x, x),
    )

    available_types = sorted(
        alerts_df["type"].dropna().unique().tolist()
    )

    selected_types = st.multiselect(
        "Type d'incident",
        options=available_types,
        default=available_types,
    )

    available_ips = (
        ["Toutes les IP"]
        + sorted(alerts_df["source_ip"].dropna().unique().tolist())
    )

    selected_ip = st.selectbox(
        "Adresse IP source",
        options=available_ips
    )

    search_query = st.text_input(
        "Rechercher une IP ou une description",
        placeholder="Ex. : 192.168.1.105"
    )


# =====================================================
# APPLICATION DES FILTRES
# =====================================================

filtered_alerts_df = alerts_df.copy()

if not filtered_alerts_df.empty:

    if selected_severities:

        filtered_alerts_df = filtered_alerts_df[
            filtered_alerts_df["severity"].isin(selected_severities)
        ]

    else:
        filtered_alerts_df = filtered_alerts_df.iloc[0:0]

    if selected_types:

        filtered_alerts_df = filtered_alerts_df[
            filtered_alerts_df["type"].isin(selected_types)
        ]

    else:
        filtered_alerts_df = filtered_alerts_df.iloc[0:0]

    if selected_ip != "Toutes les IP":

        filtered_alerts_df = filtered_alerts_df[
            filtered_alerts_df["source_ip"] == selected_ip
        ]

    if search_query.strip():

        q = search_query.strip().lower()

        mask = (
            filtered_alerts_df["source_ip"]
            .astype(str).str.lower().str.contains(q, na=False)

            | filtered_alerts_df["description"]
            .astype(str).str.lower().str.contains(q, na=False)

            | filtered_alerts_df["type"]
            .astype(str).str.lower().str.contains(q, na=False)
        )

        filtered_alerts_df = filtered_alerts_df[mask]


# =====================================================
# INFORMATIONS SUR LE FICHIER
# =====================================================

st.caption(f" Fichier analysé : {source_label}")

st.divider()


# =====================================================
# INDICATEURS DE SÉCURITÉ
# =====================================================

total_events = len(events)

total_alerts = len(filtered_alerts_df)

suspicious_ips = (
    filtered_alerts_df["source_ip"].nunique()
    if not filtered_alerts_df.empty
    else 0
)

failed_logins = (
    int((events_df["status"] == "Failed").sum())
    if "status" in events_df.columns
    else 0
)

fail_rate = (
    f"{(failed_logins / total_events * 100):.1f} % d'échecs"
    if total_events > 0
    else "0 % d'échecs"
)

st.subheader("Vue d'ensemble de la sécurité")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Événements analysés", total_events)

c2.metric(
    "Alertes de sécurité",
    total_alerts,
    delta=f"sur {len(alerts)} au total"
)

c3.metric("Adresses IP suspectes", suspicious_ips)

c4.metric(
    "Échecs de connexion",
    failed_logins,
    delta=fail_rate,
    delta_color="inverse"
)

st.divider()


# =====================================================
# ACTIVITÉ D'AUTHENTIFICATION
# =====================================================

st.subheader("Activité d'authentification")

chart_col1, chart_col2 = st.columns(2)

with chart_col1:

    if "status" in events_df.columns:

        auth_counts = (
            events_df["status"]
            .value_counts()
            .reindex(["Accepted", "Failed"], fill_value=0)
            .reset_index()
        )

        auth_counts.columns = ["Status", "Count"]

        auth_counts["Status"] = auth_counts["Status"].map(
            STATUS_TRANSLATIONS
        )

        fig_auth = px.bar(
            auth_counts,
            x="Status",
            y="Count",
            color="Status",
            title="Connexions réussies et échouées",
            color_discrete_map={
                "Réussies": "#22C55E",
                "Échouées": "#EF4444",
            },
            text="Count",
        )

        fig_auth.update_layout(
            template=plotly_template,
            showlegend=False,
            margin=dict(l=20, r=20, t=55, b=20),
            xaxis_title="État de l'authentification",
            yaxis_title="Nombre d'événements",
        )

        fig_auth.update_traces(
            textposition="outside"
        )

        st.plotly_chart(
            fig_auth,
            use_container_width=True,
            config={"displayModeBar": False}
        )


# =====================================================
# RÉPARTITION DES ALERTES
# =====================================================

with chart_col2:

    st.markdown("#### Répartition des alertes par gravité")

    if not filtered_alerts_df.empty:

        severity_counts = (
            filtered_alerts_df["severity"]
            .value_counts()
            .reset_index()
        )

        severity_counts.columns = ["Severity", "Count"]

        severity_counts["Severity"] = severity_counts["Severity"].map(
            SEVERITY_TRANSLATIONS
        )

        fig_severity = px.pie(
            severity_counts,
            names="Severity",
            values="Count",
            hole=0.55,
            color="Severity",
            color_discrete_map={
                "Élevée": "#EF4444",
                "Moyenne": "#F59E0B",
                "Faible": "#22C55E",
            },
        )

        fig_severity.update_layout(
            template=plotly_template,
            margin=dict(l=20, r=20, t=30, b=20),
            legend_title="Niveau de gravité",
        )

        fig_severity.update_traces(
            textinfo="value+percent"
        )

        st.plotly_chart(
            fig_severity,
            use_container_width=True,
            config={"displayModeBar": False}
        )

    else:

        st.info(
            "Aucune alerte de sécurité ne correspond aux filtres actuels."
        )


st.divider()


# =====================================================
# INCIDENTS DÉTECTÉS
# =====================================================

st.subheader(" Incidents de sécurité détectés")

if not filtered_alerts_df.empty:

    display_df = filtered_alerts_df.copy()

    display_df["severity"] = display_df["severity"].map(
        lambda x: SEVERITY_TRANSLATIONS.get(x, x)
    )

    display_df = display_df.rename(
        columns={
            "type": "Type d'incident",
            "source_ip": "Adresse IP source",
            "severity": "Gravité",
            "failed_attempts": "Tentatives échouées",
            "timestamp": "Horodatage",
            "description": "Description",
        }
    )

    styled_df = display_df.style.map(
        style_severity,
        subset=["Gravité"]
    )

    st.dataframe(
        styled_df,
        use_container_width=True,
        hide_index=True,
        height=290,
    )

else:

    st.success(
        "Aucun incident de sécurité ne correspond aux critères sélectionnés."
    )


st.divider()


# =====================================================
# EXPORT DES RAPPORTS
# =====================================================

st.subheader(" Exporter les rapports de sécurité")

st.caption(
    "Les rapports téléchargés contiennent uniquement les incidents "
    "correspondant aux filtres sélectionnés."
)

export_records = filtered_alerts_df.to_dict(
    orient="records"
)

json_data = json.dumps(
    export_records,
    indent=4,
    default=str
)

csv_data = filtered_alerts_df.to_csv(
    index=False
)

stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

exp_col1, exp_col2 = st.columns(2)

with exp_col1:

    st.download_button(
        label=" Télécharger le rapport JSON",
        data=json_data,
        file_name=f"alertes_{stamp}.json",
        mime="application/json",
        use_container_width=True,
    )

with exp_col2:

    st.download_button(
        label=" Télécharger le rapport CSV",
        data=csv_data,
        file_name=f"alertes_{stamp}.csv",
        mime="text/csv",
        use_container_width=True,
    )


# =====================================================
# PIED DE PAGE
# =====================================================

st.markdown(
    """
    <div class="footer">
        Mini-SOC Log Analyzer | Python • Streamlit • Plotly
    </div>
    """,
    unsafe_allow_html=True,
)
