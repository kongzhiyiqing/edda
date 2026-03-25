# Overview page

import time
from datetime import datetime, timedelta

import streamlit as st
import pandas as pd
import sys
from pathlib import Path

# parent `web/` on sys.path for api_client / i18n imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from api_client import APIClient
from i18n import t


def render(api_client: APIClient):
    
    st.markdown(t("overview_description"))
    
    # Auto refresh settings
    col_refresh, col_time = st.columns([1, 3])
    with col_refresh:
        auto_refresh = st.checkbox(t("auto_refresh", seconds=5), value=False, key="overview_auto_refresh")
    with col_time:
        if auto_refresh:
            st.caption(f"🔄 {t('last_updated')}: {datetime.now().strftime('%H:%M:%S')}")
    
    # Get data
    try:
        stats = api_client.get_statistics()
        dashboard_data = api_client.get_dashboard_data()
    except Exception as e:
        st.error(f"{t('error')}: {e}")
        return
    
    # key indicator card
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            label=f"📦 {t('total_assets')}",
            value=stats.get("total_assets", 0),
            delta=f"+{stats.get('discovered_today', 0)} {t('discovered_today')}" if stats.get('discovered_today', 0) > 0 else f"0 {t('discovered_today')}"
        )
    
    with col2:
        active_count = stats.get("active_assets", 0)
        total = stats.get("total_assets", 1)
        percentage = (active_count / total * 100) if total > 0 else 0
        st.metric(
            label=f"🟢 {t('active_assets')}",
            value=f"{active_count}",
            delta=f"{percentage:.1f}%"
        )
    
    with col3:
        st.metric(
            label=f"📊 {t('asset_type')}",
            value=len(stats.get("by_type", []))
        )
    
    with col4:
        st.metric(
            label=f"📅 {t('discovery_trend')}",
            value=stats.get("discovered_this_week", 0)
        )
    
    st.markdown("---")
    
    # two column layout
    col_left, col_right = st.columns([2, 1])
    
    with col_left:
        st.subheader(f"📈 {t('asset_trends')}")
        
        # Get trend data
        try:
            trends = api_client.get_discovery_trends(days=14)
            
            if trends:
                df_trends = pd.DataFrame(trends)
                df_trends['timestamp'] = pd.to_datetime(df_trends['timestamp'])
                
                # Draw a line chart
                st.line_chart(
                    df_trends.set_index('timestamp')['count'],
                    use_container_width=True
                )
            else:
                st.info(t("info"))
        except Exception as e:
            st.warning(f"{t('warning')}: {e}")
    
    with col_right:
        st.subheader(f"📋 {t('type_distribution')}")
        
        # Type distribution pie chart data
        by_type = stats.get("by_type", [])
        if by_type:
            df_types = pd.DataFrame(by_type)
            
            # Display using a bar chart
            st.bar_chart(
                df_types.set_index('asset_type')['count'],
                use_container_width=True
            )
        else:
            st.info(t("info"))
    
    st.markdown("---")
    
    # Recently discovered assets
    st.subheader(f"🔍 {t('recent_assets')}")
    
    try:
        recent_assets = api_client.list_assets(limit=5)
        assets = recent_assets.get("assets", [])
        
        if assets:
            # Convert DataFrame
            df_assets = pd.DataFrame([
                {
                    "ID": a["id"][:8] + "...",
                    t("asset_name"): a.get("hostname") or a.get("name") or "N/A",
                    t("ip_address"): a.get("primary_ip") or "N/A",
                    t("asset_type"): a.get("asset_type", "unknown"),
                    t("status"): a.get("status", "unknown"),
                    t("last_seen"): a.get("first_seen", "N/A")
                }
                for a in assets
            ])
            
            st.dataframe(df_assets, use_container_width=True, hide_index=True)
            
            # View all button
            if st.button(f"{t('view_all')} →"):
                st.session_state.current_page = "assets"
                st.rerun()
        else:
            st.info(t("no_assets"))
    except Exception as e:
        st.warning(f"{t('warning')}: {e}")
    
    st.markdown("---")
    
    # System status
    st.subheader(f"⚡ {t('system_info')}")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.markdown(f"""
        **{t('api_service')}**
        - {t('status')}: 🟢 {t('api_connected')}
        - {t('version')}: 1.0.0
        """)
    
    with col2:
        st.markdown(f"""
        **{t('database')}**
        - {t('type')}: Neo4j
        - {t('status')}: 🟢 {t('connection_success')}
        """)
    
    with col3:
        # Get task statistics
        try:
            tasks = api_client.list_discovery_tasks()
            running_tasks = len([task for task in tasks if task.get("status") == "running"])
            
            st.markdown(f"""
            **{t('discovery_title')}**
            - {t('running')}: {running_tasks}
            - {t('total_tasks')}: {len(tasks)}
            """)
        except:
            st.markdown(f"""
            **{t('discovery_title')}**
            - {t('running')}: -
            - {t('total_tasks')}: -
            """)
    
    # Quick operation
    st.markdown("---")
    st.subheader(f"⚡ {t('quick_stats')}")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if st.button(f"🔍 {t('new_task')} 🔍", use_container_width=True):
            st.session_state.current_page = "discovery"
            st.rerun()
    
    with col2:
        if st.button(f"{t('nav_assets')} 🖥️", use_container_width=True):
            st.session_state.current_page = "assets"
            st.rerun()
    
    with col3:
        if st.button(f"{t('nav_topology')} 🕸️", use_container_width=True):
            st.session_state.current_page = "topology"
            st.rerun()
    
    with col4:
        if st.button(f"{t('nav_settings')} ⚙️", use_container_width=True):
            st.session_state.current_page = "settings"
            st.rerun()
    
    # Automatic refresh logic
    if auto_refresh:
        time.sleep(5)
        st.rerun()
