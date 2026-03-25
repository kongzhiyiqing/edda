# System settings page

import streamlit as st
import sys
from pathlib import Path
import json
from datetime import datetime

# parent `web/` on sys.path for api_client / i18n imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from api_client import APIClient
from i18n import t, set_language, get_language


def render(api_client: APIClient):
    
    st.markdown(t("about_description"))
    
    # Tabs (add language settings)
    tab1, tab2, tab3, tab4 = st.tabs([
        t("tab_api"),
        t("tab_system"),
        t("tab_advanced"),
        t("tab_language")
    ])
    
    with tab1:
        render_api_settings(api_client)
    
    with tab2:
        render_system_info(api_client)
    
    with tab3:
        render_advanced_settings(api_client)
    
    with tab4:
        render_language_settings()


def render_api_settings(api_client: APIClient):
    
    st.markdown(f"### {t('api_connection_settings')}")
    
    current_url = api_client.base_url
    
    new_url = st.text_input(
        t("api_base_url"),
        value=current_url,
        help=t("api_help_text")
    )
    
    col1, col2 = st.columns([1, 3])
    
    with col1:
        if st.button(t("test_connection")):
            try:
                health = api_client.health_check()
                if health.get("status") == "healthy":
                    st.success(t("connection_success"))
                else:
                    st.error(t("connection_error"))
            except Exception as e:
                st.error(f"{t('connection_failed')}: {e}")
    
    with col2:
        if st.button(t("save_settings"), type="primary"):
            st.session_state.api_client = APIClient(new_url)
            st.success(t("api_updated"))
            st.rerun()
    
    st.markdown("---")
    
    # Show current connection information
    st.markdown(f"### {t('current_connection')}")
    
    try:
        info = api_client.get_api_info()
        
        st.markdown(f"**{t('api_name')}:** {info.get('name', 'N/A')}")
        st.markdown(f"**{t('api_version')}:** {info.get('version', 'N/A')}")
        st.markdown(f"**{t('current_address')}:** {api_client.base_url}")
        
        with st.expander(t("available_endpoints")):
            endpoints = info.get("endpoints", {})
            for name, url in endpoints.items():
                st.markdown(f"- **{name}:** `{url}`")
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")


def render_system_info(api_client: APIClient):
    
    st.markdown(f"### {t('system_info')}")
    
    try:
        health = api_client.health_check()
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown(f"#### {t('api_service')}")
            st.markdown(f"**{t('status')}:** {health.get('status', 'unknown')}")
            st.markdown(f"**{t('database')}:** {health.get('database', 'unknown')}")
        
        with col2:
            st.markdown(f"#### {t('statistics_overview')}")
            
            try:
                stats = api_client.get_statistics()
                st.markdown(f"**{t('total_assets')}:** {stats.get('total_assets', 0)}")
                st.markdown(f"**{t('active_assets')}:** {stats.get('active_assets', 0)}")
                st.markdown(f"**{t('discovered_today')}:** {stats.get('discovered_today', 0)}")
            except:
                st.info(t("info"))
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")
    
    st.markdown("---")
    
    # Version information
    st.markdown(f"### {t('version_info')}")
    
    st.markdown(f"""
    | {t('component')} | {t('version')} |
    |------|------|
    | {t('web_dashboard')} | 1.0.0 |
    | API | 1.0.0 |
    | Collector | 1.0.0 |
    | Enricher | 1.0.0 |
    | Correlator | 1.0.0 |
    """)
    
    st.markdown("---")
    
    # Release Statement
    st.markdown(f"### {t('version_statement')}")
    
    st.warning(f"""
    ⚠️ **{t('beta_version_notice')}**
    
    {t('beta_version_desc')}
    
    - {t('beta_warning_1')}
    - {t('beta_warning_2')}
    - {t('beta_warning_3')}
    - {t('beta_warning_4')}
    """)
    
    st.markdown(f"""
    #### {t('software_features')}
    
    1. **{t('feature_passive_discovery')}**: {t('feature_passive_desc')}
    2. **{t('feature_active_scan')}**: {t('feature_active_desc')}
    3. **{t('feature_asset_correlation')}**: {t('feature_correlation_desc')}
    4. **{t('feature_risk_detection')}**: {t('feature_risk_desc')}
    5. **{t('feature_topology')}**: {t('feature_topology_desc')}
    6. **{t('feature_bilingual')}**: {t('feature_bilingual_desc')}
    """)
    
    st.markdown(f"""
    #### {t('usage_restrictions')}
    
    - {t('restriction_1')}
    - {t('restriction_2')}
    - {t('restriction_3')}
    """)


def render_language_settings():
    
    st.markdown(f"### {t('language_settings')}")
    
    languages = {
        "zh": t("language_zh"),
        "en": t("language_en")
    }
    
    current_lang = get_language()
    
    st.markdown(f"**{t('current_language')}:** {languages[current_lang]}")
    
    st.markdown("---")
    
    selected_lang = st.radio(
        t("select_language"),
        options=list(languages.keys()),
        format_func=lambda x: languages[x],
        index=list(languages.keys()).index(current_lang) if current_lang in languages else 0,
        help=t("language_help")
    )
    
    if selected_lang != current_lang:
        st.session_state.language = selected_lang
        set_language(selected_lang)
        st.success(t("language_changed", language=languages[selected_lang]))
        st.rerun()
    
    st.markdown("---")
    
    # Language description
    st.markdown(f"""
    ### 📝 {t('about')}
    
    {t('language_help')}
    
    **{t('language_zh')}**: 中文界面，适用于中文用户
    
    **{t('language_en')}**: English interface for international users
    """)


def delete_all_assets(api_client: APIClient):
    try:
        # Get all assets
        all_assets = []
        skip = 0
        limit = 100
        
        while True:
            response = api_client.list_assets(skip=skip, limit=limit)
            assets = response.get("assets", [])
            if not assets:
                break
            all_assets.extend(assets)
            skip += limit
        
        if not all_assets:
            return True, 0
        
        # Delete one by one
        deleted_count = 0
        errors = []
        
        for asset in all_assets:
            asset_id = asset.get("id")
            if asset_id:
                try:
                    if api_client.delete_asset(asset_id):
                        deleted_count += 1
                    else:
                        errors.append(f"Delete {asset_id} failed")
                except Exception as e:
                    errors.append(f"{asset_id}: {str(e)}")
        
        return deleted_count == len(all_assets), deleted_count
    except Exception as e:
        return False, str(e)


def export_all_data(api_client: APIClient):
    try:
        data = {
            "export_time": datetime.now().isoformat(),
            "version": "1.0.0",
            "assets": [],
            "tasks": []
        }
        
        # Get all assets
        skip = 0
        limit = 100
        while True:
            response = api_client.list_assets(skip=skip, limit=limit)
            assets = response.get("assets", [])
            if not assets:
                break
            data["assets"].extend(assets)
            skip += limit
        
        # Get all tasks
        tasks = api_client.list_discovery_tasks()
        data["tasks"] = tasks
        
        return data
    except Exception as e:
        return None


def render_advanced_settings(api_client: APIClient):
    
    st.markdown(f"### {t('advanced_settings')}")
    
    st.warning(t("advanced_warning"))
    
    # Data management
    st.subheader(t("data_management"))
    
    # Clear all assets
    with st.expander(t("clear_all_assets"), expanded=False):
        st.warning(t("clear_warning"))
        
        if "delete_confirm" not in st.session_state:
            st.session_state.delete_confirm = False
        
        confirm = st.checkbox(t("confirm_delete"), 
                              value=st.session_state.delete_confirm,
                              key="delete_all_confirm")
        
        col1, col2 = st.columns(2)
        with col1:
            if st.button(t("execute_delete"), type="primary", disabled=not confirm):
                with st.spinner(t("loading")):
                    success, result = delete_all_assets(api_client)
                    if success:
                        st.success(t("delete_success", count=result))
                        st.balloons()
                    else:
                        st.error(f"{t('delete_failed')}: {result}")
        with col2:
            if st.button(t("cancel")):
                st.session_state.delete_confirm = False
                st.rerun()
    
    # Relink all assets
    with st.expander(t("recorrelate_assets"), expanded=False):
        st.info(t("recorrelate_info"))
        
        if st.button(t("start_task")):
            try:
                task = api_client.create_discovery_task(
                    "correlation",
                    params={"scope": "all", "reason": "manual_full_correlation"}
                )
                task_id = task.get("id", "N/A")
                st.success(t("task_created", task_id=task_id))
                st.info(t("check_progress"))
            except Exception as e:
                st.error(f"{t('error')}: {e}")
    
    # Export all data
    with st.expander(t("export_data"), expanded=False):
        if st.button(t("generate_export")):
            with st.spinner(t("loading")):
                data = export_all_data(api_client)
                if data:
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    filename = f"asset_discovery_export_{timestamp}.json"
                    json_str = json.dumps(data, indent=2, ensure_ascii=False)
                    
                    st.success(t("export_success", 
                               assets=len(data['assets']), 
                               tasks=len(data['tasks'])))
                    st.download_button(
                        label=t("download_json"),
                        data=json_str.encode('utf-8'),
                        file_name=filename,
                        mime="application/json"
                    )
                    
                    # Show export summary
                    with st.expander(t("export_summary")):
                        st.json({
                            t("total_assets"): len(data['assets']),
                            t("total_tasks"): len(data['tasks']),
                            t("export_time"): data['export_time'],
                            t("version"): data['version']
                        })
                else:
                    st.error(t("error"))
    
    st.markdown("---")
    
    # Performance settings
    st.subheader(t("performance_settings"))
    
    st.slider(
        t("refresh_interval"),
        min_value=5,
        max_value=300,
        value=30,
        step=5,
        help=t("refresh_help")
    )
    
    st.slider(
        t("max_records"),
        min_value=50,
        max_value=1000,
        value=100,
        step=50,
        help=t("max_records_help")
    )
    
    st.markdown("---")
    
    # Log settings
    st.subheader(t("log_settings"))
    
    st.selectbox(
        t("log_level"),
        ["DEBUG", "INFO", "WARNING", "ERROR"],
        index=1
    )
    
    st.checkbox(t("enable_verbose_log"), value=False)
    
    st.markdown("---")
    
    # about
    st.subheader(t("about"))
    
    st.markdown(f"""
    **Virtual Asset Discovery System**
    
    {t('about_description')}
    
    - **{t('author')}:** YU Shijie
    - **{t('supervisor')}:** Williams, Joseph
    - **{t('university')}:** University of Hertfordshire
    - **{t('project')}:** BSc Computer Science Final Year Project
    """)
    
    st.caption(f"© 2024 Virtual Asset Discovery System. {t('all_rights_reserved')}")
