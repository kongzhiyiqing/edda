# Asset management page

import json
import time
from typing import Optional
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
    
    st.markdown(t("assets_description"))
    
    # Check if there is a selected asset (details view)
    if st.session_state.get("selected_asset"):
        render_asset_detail(api_client, st.session_state.selected_asset)
        return
    
    # Otherwise show list view
    render_asset_list(api_client)


def render_asset_list(api_client: APIClient):
    
    # Search and filter
    col1, col2, col3 = st.columns([2, 1, 1])
    
    with col1:
        search_query = st.text_input(f"🔍 {t('search')}", placeholder=t("search_placeholder"))
    
    with col2:
        filter_type = st.selectbox(
            t("asset_type"),
            [t("all"), "server", "container", "database", "web_service", 
             "network_device", "security_device"]
        )
    
    with col3:
        filter_status = st.selectbox(
            t("status"),
            [t("all"), "active", "inactive", "discovered"]
        )
    
    # Get asset data
    try:
        if search_query:
            result = api_client.search_assets(search_query, limit=100)
        else:
            params = {"limit": 100}
            if filter_type != t("all"):
                params["asset_type"] = filter_type
            if filter_status != t("all"):
                params["status"] = filter_status
            
            result = api_client.list_assets(**params)
        
        assets = result.get("assets", [])
        total = result.get("total", 0)
        
        st.caption(t("total_records", count=total))
        
        if assets:
            # Convert DataFrame
            df = pd.DataFrame([
                {
                    "ID": a["id"],
                    t("asset_name"): a.get("hostname") or a.get("name") or "N/A",
                    t("ip_address"): a.get("primary_ip") or "N/A",
                    t("mac_address"): a.get("primary_mac") or "N/A",
                    t("asset_type"): a.get("asset_type", "unknown"),
                    t("operating_system"): a.get("operating_system") or "N/A",
                    t("status"): a.get("status", "unknown"),
                    t("confidence_score"): f"{a.get('confidence_score', 0)*100:.0f}%",
                    t("last_seen"): format_datetime(a.get("last_seen"))
                }
                for a in assets
            ])
            
            # show table
            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "ID": st.column_config.TextColumn("ID", width="small"),
                    t("asset_name"): st.column_config.TextColumn(t("asset_name"), width="medium"),
                    t("ip_address"): st.column_config.TextColumn(t("ip_address"), width="medium"),
                    t("asset_type"): st.column_config.TextColumn(t("asset_type"), width="small"),
                    t("status"): st.column_config.TextColumn(t("status"), width="small"),
                }
            )
            
            # Action button
            st.markdown("---")
            st.markdown(f"**{t('actions')}**")
            
            col1, col2, col3 = st.columns(3)
            
            with col1:
                selected_id = st.selectbox(
                    t("select_task"),
                    options=[a["id"] for a in assets],
                    format_func=lambda x: next(
                        (a.get("hostname") or a.get("name") or x[:8] 
                         for a in assets if a["id"] == x), x[:8]
                    )
                )
                
                if st.button(f"📄 {t('view_details')}"):
                    st.session_state.selected_asset = selected_id
                    st.rerun()
            
            with col2:
                st.markdown(f"**{t('actions')}**")
                if st.button(f"🗑️ {t('delete')}"):
                    if selected_id:
                        if api_client.delete_asset(selected_id):
                            st.success(t("success"))
                            st.rerun()
                        else:
                            st.error(t("error"))
            
            with col3:
                st.markdown(f"**{t('export_data')}**")
                # Use download_button directly to avoid nesting
                csv = df.to_csv(index=False)
                st.download_button(
                    f"📥 {t('download_json')}",
                    csv,
                    f"assets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    "text/csv"
                )
        else:
            st.info(t("no_assets"))
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")
    
    # Add new asset
    st.markdown("---")
    with st.expander(f"➕ {t('add_asset')}"):
        render_create_form(api_client)


def render_asset_detail(api_client: APIClient, asset_id: str):
    
    # back button
    if st.button(f"← {t('back')}"):
        st.session_state.selected_asset = None
        st.rerun()
    
    try:
        asset = api_client.get_asset(asset_id)
        
        if not asset:
            st.error(t("error"))
            return
        
        # Basic information
        st.subheader(t("system_info"))
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.markdown(f"**ID:** `{asset['id']}`")
            st.markdown(f"**{t('asset_name')}:** {asset.get('name') or 'N/A'}")
            st.markdown(f"**{t('hostname')}:** {asset.get('hostname') or 'N/A'}")
            st.markdown(f"**{t('display_name')}:** {asset.get('display_name') or 'N/A'}")
        
        with col2:
            st.markdown(f"**{t('asset_type')}:** {asset.get('asset_type', 'unknown')}")
            st.markdown(f"**{t('category')}:** {asset.get('category') or 'N/A'}")
            st.markdown(f"**{t('status')}:** {asset.get('status', 'unknown')}")
            st.markdown(f"**{t('confidence_score')}:** {asset.get('confidence_score', 0)*100:.1f}%")
        
        with col3:
            st.markdown(f"**{t('discovery_method')}:** {asset.get('discovery_method', 'unknown')}")
            st.markdown(f"**{t('discovery_source')}:** {asset.get('discovery_source') or 'N/A'}")
            st.markdown(f"**{t('first_seen')}:** {format_datetime(asset.get('first_seen'))}")
            st.markdown(f"**{t('last_seen')}:** {format_datetime(asset.get('last_seen'))}")
        
        st.markdown("---")
        
        # Network information
        st.subheader(t("network_relation"))
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown(f"**{t('primary_ip')}:** {asset.get('primary_ip') or 'N/A'}")
            st.markdown(f"**{t('primary_mac')}:** {asset.get('primary_mac') or 'N/A'}")
        
        with col2:
            # All network interfaces
            interfaces = asset.get("network_interfaces", [])
            if interfaces:
                st.markdown(f"**{t('network_interfaces')}:**")
                for iface in interfaces:
                    st.markdown(
                        f"- {iface.get('interface_name') or 'Interface'}: "
                        f"{iface.get('ip_address') or 'N/A'} / "
                        f"{iface.get('mac_address') or 'N/A'}"
                    )
        
        st.markdown("---")
        
        # System information
        st.subheader(t("system_info"))
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.markdown(f"**{t('operating_system')}:** {asset.get('operating_system') or 'N/A'}")
        
        with col2:
            st.markdown(f"**{t('os_version')}:** {asset.get('os_version') or 'N/A'}")
        
        with col3:
            st.markdown(f"**{t('architecture')}:** {asset.get('architecture') or 'N/A'}")
        
        st.markdown("---")
        
        # Service information
        services = asset.get("services", [])
        if services:
            st.subheader(f"{t('services')} ({len(services)})")
            
            services_data = [
                {
                    t("port"): s.get("port"),
                    t("protocol"): s.get("protocol"),
                    t("service_name"): s.get("service_name") or "unknown",
                    t("version"): s.get("version") or "N/A",
                    "Banner": (s.get("banner") or "N/A")[:50]
                }
                for s in services
            ]
            
            st.dataframe(
                pd.DataFrame(services_data),
                use_container_width=True,
                hide_index=True
            )
        
        st.markdown("---")
        
        # Label
        st.subheader(t("tags"))
        
        tags = asset.get("tags", [])
        if tags:
            # Use markdown to display tags (compatible with older versions of Streamlit)
            tag_html = " ".join([f"<span style='background-color: #1f77b4; color: white; padding: 2px 8px; border-radius: 10px; margin-right: 5px; font-size: 12px;'>{tag}</span>" for tag in tags])
            st.markdown(tag_html, unsafe_allow_html=True)
        else:
            st.info(t("info"))
        
        # Add tag
        new_tag = st.text_input(t("add_tag"), key="new_tag")
        if st.button(t("add"), key="add_tag"):
            if new_tag:
                try:
                    api_client.add_asset_tags(asset_id, [new_tag])
                    st.success(f"{t('success')}: '{new_tag}'")
                    st.rerun()
                except Exception as e:
                    st.error(f"{t('error')}: {e}")
        
        st.markdown("---")
        
        # property
        properties = asset.get("properties", {})
        if properties:
            st.subheader(t("properties"))
            
            # Filter out system internal properties
            display_props = {
                k: v for k, v in properties.items() 
                if not k.startswith("_") and k not in ["merged_from", "enriched_by"]
            }
            
            if display_props:
                st.json(display_props)
    
    except Exception as e:
        st.error(f"{t('error')}: {e}")


def render_create_form(api_client: APIClient):
    
    with st.form("create_asset_form"):
        name = st.text_input(t("asset_name"))
        hostname = st.text_input(t("hostname"))
        ip = st.text_input(t("ip_address"))
        mac = st.text_input(t("mac_address"))
        asset_type = st.selectbox(
            t("asset_type"),
            ["server", "container", "database", "web_service", 
             "network_device", "security_device", "endpoint"]
        )
        os = st.text_input(t("operating_system"))
        
        submitted = st.form_submit_button(t("create"))
        
        if submitted:
            try:
                asset_data = {
                    "name": name,
                    "hostname": hostname,
                    "primary_ip": ip,
                    "primary_mac": mac,
                    "asset_type": asset_type,
                    "operating_system": os,
                    "status": "active"
                }
                
                result = api_client.create_asset(asset_data)
                st.success(f"{t('success')}: {result.get('id', 'N/A')}")
                st.rerun()
            except Exception as e:
                st.error(f"{t('error')}: {e}")


def format_datetime(dt_str: Optional[str]) -> str:
    if not dt_str:
        return "N/A"
    try:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except:
        return dt_str[:16] if len(dt_str) > 16 else dt_str
