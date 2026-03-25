# Statistical analysis page

from datetime import datetime, timedelta
from collections import Counter

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import sys
from pathlib import Path
from typing import TYPE_CHECKING

# parent `web/` on sys.path for api_client / i18n imports
sys.path.insert(0, str(Path(__file__).parent.parent))

if TYPE_CHECKING:
    from api_client import APIClient
else:
    from api_client import APIClient

from i18n import t


def _safe_services(asset: dict):
    services = asset.get("services") or []
    return services if isinstance(services, list) else []


def render(api_client: APIClient):
    
    st.markdown(t("statistics_description"))
    
    # Get all assets
    try:
        assets = []
        skip = 0
        limit = 500
        while True:
            batch = api_client.list_assets(skip=skip, limit=limit).get("assets", [])
            if not batch:
                break
            assets.extend(batch)
            skip += len(batch)
            if len(batch) < limit:
                break
    except Exception as e:
        st.error(f"{t('error')}: {e}")
        return
    
    total = len(assets)
    
    if total == 0:
        st.info(t("no_assets"))
        return
    
    # ========== First row: core indicators ==========
    st.markdown(f"### {t('core_metrics')}")
    
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric(t("total_assets"), total)
    
    with col2:
        active = sum(1 for a in assets if a.get('status') == 'active')
        st.metric(t("active_assets"), active, f"{active/total*100:.0f}%")
    
    with col3:
        services = set()
        for a in assets:
            for s in _safe_services(a):
                port = s.get('port')
                if port:
                    services.add(port)
        st.metric(t("open_port_types"), len(services))
    
    with col4:
        web_count = sum(1 for a in assets 
                       if any(s.get('port') in [80, 443] for s in _safe_services(a)))
        st.metric(t("web_services"), web_count)
    
    with col5:
        high_risk = sum(1 for a in assets 
                       if any(s.get('port') in [22, 23, 3389, 3306] 
                             for s in _safe_services(a)))
        st.metric(t("high_risk_assets"), high_risk)
    
    st.divider()
    
    # ========== Second line: Discovery method & status distribution ==========
    st.markdown(f"### {t('distribution_stats')}")
    
    col1, col2, col3 = st.columns(3)
    
    # Discovery method distribution
    with col1:
        st.markdown(f"**🔍 {t('discovery_method')}**")
        
        method_map = {
            "passive_traffic": t("discovery_method_passive"),
            "active_scan": t("discovery_method_active"),
            "api_enrichment": t("discovery_method_api"),
            "agent_report": t("discovery_method_agent"),
            "manual_entry": t("discovery_method_manual")
        }
        
        methods = Counter()
        for a in assets:
            m = a.get('discovery_method', 'unknown')
            methods[method_map.get(m, m)] += 1
        
        df = pd.DataFrame({
            t('discovery_method'): list(methods.keys()),
            t('count'): list(methods.values())
        })
        
        fig = px.pie(df, values=t('count'), names=t('discovery_method'), hole=0.5,
                    color_discrete_sequence=px.colors.qualitative.Set2)
        fig.update_layout(height=300, showlegend=False, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
        
        # show table
        df[t('percentage')] = df[t('count')].apply(lambda x: f"{x/total*100:.1f}%")
        st.dataframe(df, hide_index=True, use_container_width=True, height=150)
    
    # state distribution
    with col2:
        st.markdown(f"**📍 {t('status')}**")
        
        status_map = {
            "active": t("status_active"),
            "inactive": t("status_inactive"),
            "discovered": t("status_discovered"),
            "deprecated": t("status_deprecated")
        }
        
        statuses = Counter()
        for a in assets:
            s = a.get('status', 'unknown')
            statuses[status_map.get(s, s)] += 1
        
        df = pd.DataFrame({
            t('status'): list(statuses.keys()),
            t('count'): list(statuses.values())
        })
        
        fig = px.bar(df, x=t('status'), y=t('count'), color=t('count'),
                    color_continuous_scale='Blues')
        fig.update_layout(height=300, showlegend=False, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
        
        df[t('percentage')] = df[t('count')].apply(lambda x: f"{x/total*100:.1f}%")
        st.dataframe(df, hide_index=True, use_container_width=True, height=150)
    
    # Type distribution
    with col3:
        st.markdown(f"**📦 {t('asset_type')}**")
        
        types = Counter(a.get('asset_type', 'unknown') for a in assets)
        
        df = pd.DataFrame({
            t('asset_type'): list(types.keys()),
            t('count'): list(types.values())
        })
        
        fig = px.pie(df, values=t('count'), names=t('asset_type'),
                    color_discrete_sequence=px.colors.qualitative.Pastel)
        fig.update_layout(height=300, showlegend=False, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
        
        df[t('percentage')] = df[t('count')].apply(lambda x: f"{x/total*100:.1f}%")
        st.dataframe(df, hide_index=True, use_container_width=True, height=150)
    
    st.divider()
    
    # ========== Line 3: Network & Service Analysis ==========
    st.markdown(f"### {t('network_service_analysis')}")
    
    col1, col2 = st.columns(2)
    
    # Subnet distribution
    with col1:
        st.markdown(f"**🗺️ {t('subnet_dist_top10')}**")
        
        subnets = Counter()
        for a in assets:
            ip = a.get('primary_ip') or ''
            if '.' in ip:
                parts = ip.split('.')
                subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else ip
                subnets[subnet] += 1
        
        top_subnets = subnets.most_common(10)
        df = pd.DataFrame(top_subnets, columns=[t('subnet'), t('asset_count')])
        
        fig = px.bar(df, x=t('subnet'), y=t('asset_count'), color=t('asset_count'),
                    color_continuous_scale='Viridis')
        fig.update_layout(height=250, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
    
    # Port distribution
    with col2:
        st.markdown(f"**{t('top10_service_ports')}**")
        
        ports = Counter()
        for a in assets:
            for s in _safe_services(a):
                port = s.get('port')
                if port:
                    ports[port] += 1
        
        top_ports = ports.most_common(10)
        df = pd.DataFrame(top_ports, columns=[t('port'), t('count')])
        
        # Add common service names
        common = {80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 53: 'DNS', 3306: 'MySQL',
                 5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'}
        df[t('service')] = df[t('port')].apply(lambda x: common.get(x, 'Unknown'))
        
        fig = px.bar(df, x=t('port'), y=t('count'), color=t('count'),
                    color_continuous_scale='Plasma', hover_data=[t('service')])
        fig.update_layout(height=250, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
    
    st.divider()
    
    # ========== Row 4: Risk Analysis ==========
    st.markdown(f"### {t('risk_analysis')}")
    
    # Identify risky assets
    high_risk_ports = {22: 'SSH', 23: 'Telnet', 3389: 'RDP', 445: 'SMB'}
    med_risk_ports = {21: 'FTP', 25: 'SMTP', 1433: 'MSSQL', 3306: 'MySQL'}
    
    high_risk = []
    med_risk = []
    
    for a in assets:
        ports = {s.get('port'): s for s in _safe_services(a)}
        
        high_found = [(p, high_risk_ports[p]) for p in ports if p in high_risk_ports]
        med_found = [(p, med_risk_ports[p]) for p in ports if p in med_risk_ports]
        
        if high_found:
            high_risk.append({'ip': a.get('primary_ip'), 'name': a.get('name'), 
                            'ports': high_found})
        elif med_found:
            med_risk.append({'ip': a.get('primary_ip'), 'name': a.get('name'),
                           'ports': med_found})
    
    col1, col2 = st.columns([1, 2])
    
    with col1:
        st.markdown(f"**{t('risk_overview')}**")
        
        # Calculate low risk quantities
        low_risk_count = total - len(high_risk) - len(med_risk)
        
        # Create data explicitly specifying color mapping
        risk_levels = [t('low_risk'), t('medium_risk'), t('high_risk')]
        risk_counts = [low_risk_count, len(med_risk), len(high_risk)]
        risk_colors = ['#2ecc71', '#f1c40f', '#e74c3c']  # Green, yellow, red
        
        risk_df = pd.DataFrame({
            t('risk_level'): risk_levels,
            t('count'): risk_counts,
            'color': risk_colors
        })
        
        # Write down the colors, don’t automatically match them randomly
        color_map = {
            t('low_risk'): '#2ecc71',      # green
            t('medium_risk'): '#f1c40f',   # yellow
            t('high_risk'): '#e74c3c'      # red
        }
        
        fig = px.pie(risk_df, values=t('count'), names=t('risk_level'), hole=0.6,
                    color=t('risk_level'),
                    color_discrete_map=color_map)
        fig.update_layout(height=280, showlegend=False, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        if high_risk:
            st.markdown(f"**{t('high_risk_assets_with_count', count=len(high_risk))}**")
            for r in high_risk[:5]:
                port_str = ', '.join([f"{p[0]}/{p[1]}" for p in r['ports']])
                st.error(f"⚠️ **{r['ip']}** - {port_str}")
        elif med_risk:
            st.markdown(f"**{t('medium_risk_assets_with_count', count=len(med_risk))}**")
            for r in med_risk[:5]:
                port_str = ', '.join([f"{p[0]}/{p[1]}" for p in r['ports']])
                st.warning(f"⚡ **{r['ip']}** - {port_str}")
        else:
            st.success(t("no_risk_found"))
    
    # end of page
