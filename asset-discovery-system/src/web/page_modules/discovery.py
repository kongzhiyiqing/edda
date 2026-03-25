# Discovery jobs / tasks UI

import time
from datetime import datetime

import streamlit as st
import pandas as pd
import sys
from pathlib import Path

# parent `web/` on sys.path for api_client / i18n imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from api_client import APIClient
from i18n import t


def render(api_client: APIClient):
    
    st.markdown(t("discovery_description"))
    
    # tab
    tab1, tab2 = st.tabs([
        f"📋 {t('task_list')}",
        f"➕ {t('new_task')}"
    ])
    
    with tab1:
        render_task_list(api_client)
    
    with tab2:
        render_create_task(api_client)


def render_task_list(api_client: APIClient):
    
    # Filter options
    col1, col2, col3 = st.columns([1, 1, 2])
    
    with col1:
        filter_status = st.selectbox(
            t("status"),
            [t("all"), "pending", "running", "completed", "failed", "cancelled"],
            key="task_filter_status"
        )
    
    with col2:
        filter_type = st.selectbox(
            t("task_type"),
            [t("all"), "zeek", "snmp", "ssh", "vmware", "correlate"],
            key="task_filter_type"
        )
    
    with col3:
        auto_refresh = st.checkbox(t("auto_refresh", seconds=5), value=False)
    
    # Load task
    try:
        params = {}
        if filter_status != t("all"):
            params["status"] = filter_status
        if filter_type != t("all"):
            params["task_type"] = filter_type
        
        tasks = api_client.list_discovery_tasks(**params)
        
        if tasks:
            # Convert DataFrame
            df_tasks = pd.DataFrame([
                {
                    t("task_id"): task["task_id"][:8] + "...",
                    t("task_type"): task.get("task_type", "unknown"),
                    t("status"): format_status(task.get("status", "unknown")),
                    t("progress"): f"{task.get('progress', 0)*100:.0f}%",
                    t("created_at"): format_datetime(task.get("created_at")),
                    t("message"): task.get("message", "")
                }
                for task in sorted(tasks, key=lambda x: x.get("created_at", ""), reverse=True)
            ])
            
            st.dataframe(
                df_tasks,
                use_container_width=True,
                hide_index=True
            )
            
            # Task action button
            st.markdown("---")
            st.markdown(f"**{t('actions')}**")
            
            col1, col2 = st.columns(2)
            
            with col1:
                selected_task = st.selectbox(
                    t("select_task"),
                    options=tasks,
                    format_func=lambda x: f"{x['task_id'][:8]} ({x.get('task_type', 'unknown')}) - {x.get('status', 'unknown')}"
                )
            
            # Don't tuck the button in col2, the nested column will explode.
            if selected_task:
                st.markdown("---")
                st.markdown(f"**{t('actions')}**")
                
                task_id = selected_task["task_id"]
                status = selected_task.get("status")
                
                # List them separately, don’t nest them
                op_col1, op_col2, op_col3 = st.columns(3)
                
                with op_col1:
                    if st.button(f"👁️ {t('view_details')}", use_container_width=True):
                        show_task_details(api_client, task_id)
                
                with op_col2:
                    if status in ["pending", "running"]:
                        if st.button(f"⏹️ {t('cancel')}", use_container_width=True):
                            try:
                                api_client.cancel_discovery_task(task_id)
                                st.success(t("success"))
                                st.rerun()
                            except Exception as e:
                                st.error(f"{t('error')}: {e}")
                    else:
                        st.button(f"⏹️ {t('cancel')}", disabled=True, use_container_width=True)
                
                with op_col3:
                    if st.button(f"🗑️ {t('delete')}", type="primary", use_container_width=True):
                        try:
                            api_client.delete_discovery_task(task_id)
                            st.success(t("success"))
                            st.rerun()
                        except Exception as e:
                            st.error(f"{t('error')}: {e}")
        else:
            st.info(t("info"))
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")
    
    # Auto refresh
    if auto_refresh:
        time.sleep(5)
        st.rerun()


def render_create_task(api_client: APIClient):
    
    task_type = st.selectbox(
        t("task_type"),
        [
            ("zeek", f"📝 {t('type_server')}"),
            ("snmp", f"📡 {t('type_network_device')}"),
            ("ssh", f"🔐 {t('type_server')}"),
            ("vmware", f"☁️ VMware"),
            ("correlate", f"🔗 {t('recorrelate_assets')}")
        ],
        format_func=lambda x: x[1]
    )
    
    task_type_value = task_type[0]
    
    # Display different parameters based on task type
    params = {}
    
    if task_type_value == "zeek":
        st.markdown(f"### {t('type_server')}")
        
        col1, col2 = st.columns(2)
        
        with col1:
            params["log_path"] = st.text_input(
                t("log_path"),
                value="./data/logs/zeek",
                help=t("log_path")
            )
        
        with col2:
            params["realtime"] = st.checkbox(
                t("refresh"),
                value=False,
                help=t("refresh_help")
            )
    
    elif task_type_value == "snmp":
        st.markdown(f"### {t('type_network_device')}")
        
        col1, col2 = st.columns(2)
        
        with col1:
            params["target_ip"] = st.text_input(
                t("ip_address"),
                placeholder="192.168.1.1",
                help=t("ip_address")
            )
        
        with col2:
            params["community"] = st.text_input(
                "Community",
                value="public",
                type="password"
            )
    
    elif task_type_value == "ssh":
        st.markdown(f"### {t('type_server')}")
        
        col1, col2 = st.columns(2)
        
        with col1:
            params["target_ip"] = st.text_input(
                t("ip_address"),
                placeholder="192.168.1.10"
            )
            params["username"] = st.text_input(t("username"))
        
        with col2:
            params["password"] = st.text_input(
                t("password"),
                type="password"
            )
            params["key_file"] = st.text_input(
                t("key_file"),
                placeholder="/path/to/key.pem"
            )
    
    elif task_type_value == "vmware":
        st.markdown(f"### VMware")
        
        params["discover_all"] = st.checkbox(
            t("view_all"),
            value=True,
            help=t("view_all")
        )
    
    elif task_type_value == "correlate":
        st.markdown(f"### {t('recorrelate_assets')}")
        
        params["enable_deduplication"] = st.checkbox(
            t("enable_deduplication"),
            value=True
        )
        params["enable_relationship"] = st.checkbox(
            t("enable_relationship"),
            value=True
        )
    
    # submit button
    st.markdown("---")
    
    col1, col2 = st.columns([1, 3])
    
    with col1:
        if st.button(f"🚀 {t('start_task')}", type="primary", use_container_width=True):
            try:
                # Filter empty parameters
                params = {k: v for k, v in params.items() if v}
                
                task = api_client.create_discovery_task(task_type_value, params)
                task_id = task['task_id'][:8]
                st.success(f"✅ {t('task_created', task_id=task_id)}")
                st.info(f"📋 {t('check_progress')}")
            
            except Exception as e:
                st.error(f"❌ {t('error')}: {e}")


def show_task_details(api_client: APIClient, task_id: str):
    
    try:
        task = api_client.get_discovery_task(task_id)
        
        st.markdown("---")
        st.markdown(f"**{t('view_details')}**")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.markdown(f"**{t('task_id')}:** `{task['task_id']}`")
            st.markdown(f"**{t('task_type')}:** {task.get('task_type', 'unknown')}")
            st.markdown(f"**{t('status')}:** {format_status(task.get('status', 'unknown'))}")
        
        with col2:
            st.markdown(f"**{t('progress')}:** {task.get('progress', 0)*100:.1f}%")
            st.markdown(f"**{t('created_at')}:** {format_datetime(task.get('created_at'))}")
            st.markdown(f"**{t('started_at')}:** {format_datetime(task.get('started_at'))}")
        
        with col3:
            st.markdown(f"**{t('completed_at')}:** {format_datetime(task.get('completed_at'))}")
            st.markdown(f"**{t('message')}:** {task.get('message', 'N/A')}")
        
        # Display parameters
        with st.expander(t("params")):
            st.json(task.get("params", {}))
        
        # If the task is completed, display the results
        if task.get("status") in ["completed", "failed"]:
            try:
                result = api_client.get_discovery_result(task_id)
                
                st.markdown(f"**{t('task_result')}**")
                
                col1, col2, col3 = st.columns(3)
                
                with col1:
                    st.metric(t("assets_discovered"), result.get("assets_discovered", 0))
                
                with col2:
                    st.metric(t("assets_updated"), result.get("assets_updated", 0))
                
                with col3:
                    st.metric(t("relationships_discovered"), result.get("relationships_discovered", 0))
                
                errors = result.get("errors", [])
                if errors:
                    st.error(t("error"))
                    for error in errors:
                        st.markdown(f"- {error}")
            
            except Exception as e:
                st.warning(f"{t('warning')}: {e}")
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")


def format_status(status: str) -> str:
    status_map = {
        "pending": f"⏳ {t('pending')}",
        "running": f"🔄 {t('running')}",
        "completed": f"✅ {t('completed')}",
        "failed": f"❌ {t('failed')}",
        "cancelled": f"🚫 {t('cancelled')}"
    }
    return status_map.get(status, status)


def format_datetime(dt_str: str) -> str:
    if not dt_str:
        return "N/A"
    try:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except:
        return dt_str[:16] if len(dt_str) > 16 else dt_str
