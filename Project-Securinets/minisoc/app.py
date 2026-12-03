import sqlite3
import pandas as pd
import streamlit as st
from db import DB_NAME, get_connection
from rules import run_detection

# Configuration de la page Streamlit
st.set_page_config(
    page_title="MiniSOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ MiniSOC — Dashboard d'Analyse et de Corrélation")

# --- Helper Functions ---
def load_events_summary():
    with get_connection() as conn:
        df_events = pd.read_sql_query("SELECT source_type, COUNT(*) as count FROM events GROUP BY source_type", conn)
    return df_events

def load_alerts(status_filter=None, severity_filter=None, search_ip=""):
    query = "SELECT * FROM alerts WHERE 1=1"
    params = []
    
    if status_filter and status_filter != "Tous":
        query += " AND status = ?"
        params.append(status_filter)
        
    if severity_filter and severity_filter != "Toutes":
        query += " AND severity = ?"
        params.append(severity_filter)
        
    if search_ip:
        query += " AND src_ip LIKE ?"
        params.append(f"%{search_ip.strip()}%")
        
    query += " ORDER BY id DESC"
    
    with get_connection() as conn:
        df_alerts = pd.read_sql_query(query, conn, params=params)
    return df_alerts

def update_alert_status(alert_id, new_status):
    with get_connection() as conn:
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (new_status, alert_id))
        conn.commit()

def load_events_for_ip(ip_address):
    with get_connection() as conn:
        df = pd.read_sql_query(
            "SELECT id, timestamp_utc, source_type, user_or_method, action_or_resource, status_code, raw_log FROM events WHERE src_ip = ? ORDER BY timestamp_utc DESC LIMIT 100",
            conn,
            params=[ip_address]
        )
    return df

# --- Sidebar Controls ---
st.sidebar.header("🕹️ Actions & Contrôles")

if st.sidebar.button("🔄 Relancer la Corrélation (`rules.py`)"):
    res = run_detection()
    st.sidebar.success(f"Corrélation terminée : {res['inserted']} insérées, {res['skipped']} ignorées.")
    st.rerun()

st.sidebar.markdown("---")
st.sidebar.header("🔍 Filtres d'Alertes")
status_opt = st.sidebar.selectbox("Statut", ["Tous", "Open", "Investigating", "Resolved", "Closed"])
severity_opt = st.sidebar.selectbox("Sévérité", ["Toutes", "HIGH", "MEDIUM", "LOW"])
search_ip = st.sidebar.text_input("Rechercher par IP", "")

# --- Top KPIs ---
with get_connection() as conn:
    total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'Open'").fetchone()[0]
    high_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'").fetchone()[0]

col1, col2, col3, col4 = st.columns(4)
col1.metric("Événements Ingestés", f"{total_events:,}")
col2.metric("Total Alertes", total_alerts)
col3.metric("Alertes Ouvertes (Open)", open_alerts)
col4.metric("Alertes critiques (HIGH)", high_alerts)

st.markdown("---")

# --- Tabs Structure ---
tab_alerts, tab_triage, tab_investigate = st.tabs(["🚨 Alertes Correlées", "✏️ Triage des Incidents", "🔍 Investigation (Logs Bruts)"])

# TAB 1: Alertes Correlées
with tab_alerts:
    st.subheader("Liste des alertes détectées")
    df_alerts = load_alerts(status_opt, severity_opt, search_ip)
    
    if df_alerts.empty:
        st.info("Aucune alerte ne correspond aux filtres sélectionnés.")
    else:
        st.dataframe(
            df_alerts,
            use_container_width=True,
            column_config={
                "id": st.column_config.NumberColumn("ID", width="small"),
                "rule_name": "Règle",
                "severity": "Sévérité",
                "src_ip": "IP Source",
                "evidence_count": "Preuves",
                "first_seen_utc": "Début (UTC)",
                "last_seen_utc": "Fin (UTC)",
                "summary": "Résumé",
                "status": "Statut",
            },
            hide_index=True
        )

# TAB 2: Triage des Incidents (Update Status)
with tab_triage:
    st.subheader("Modifier le statut d'une alerte")
    df_all_alerts = load_alerts()
    
    if df_all_alerts.empty:
        st.info("Aucune alerte disponible dans la base.")
    else:
        alert_ids = df_all_alerts["id"].tolist()
        selected_id = st.selectbox("Sélectionner une alerte par ID :", alert_ids)
        
        selected_row = df_all_alerts[df_all_alerts["id"] == selected_id].iloc[0]
        
        col_info1, col_info2 = st.columns(2)
        with col_info1:
            st.markdown(f"**Règle :** `{selected_row['rule_name']}`")
            st.markdown(f"**IP Source :** `{selected_row['src_ip']}`")
            st.markdown(f"**Sévérité :** `{selected_row['severity']}`")
        with col_info2:
            st.markdown(f"**Preuves :** {selected_row['evidence_count']} événements")
            st.markdown(f"**Statut actuel :** `{selected_row['status']}`")
            st.markdown(f"**Résumé :** {selected_row['summary']}")
            
        new_status = st.selectbox("Nouveau statut :", ["Open", "Investigating", "Resolved", "Closed"], index=["Open", "Investigating", "Resolved", "Closed"].index(selected_row["status"]))
        
        if st.button("Mettre à jour le statut"):
            update_alert_status(selected_id, new_status)
            st.success(f"Alerte #{selected_id} mise à jour avec le statut '{new_status}'.")
            st.rerun()

# TAB 3: Investigation (Logs Bruts)
with tab_investigate:
    st.subheader("Drill-down : Inspecter les événements d'une IP")
    target_ip = st.text_input("Saisir l'adresse IP à investiguer :", value=search_ip if search_ip else "183.62.140.253")
    
    if target_ip:
        df_ip_events = load_events_for_ip(target_ip)
        if df_ip_events.empty:
            st.warning(f"Aucun événement trouvé pour l'IP `{target_ip}`.")
        else:
            st.write(f"Affichage des **{len(df_ip_events)} derniers événements** pour `{target_ip}` :")
            st.dataframe(df_ip_events, use_container_width=True, hide_index=True)
            
            with st.expander("📄 Voir les logs bruts (`raw_log`)"):
                for _, row in df_ip_events.iterrows():
                    st.code(f"[{row['timestamp_utc']}] {row['raw_log']}", language="log")