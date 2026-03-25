# Topology view — Neo4j-backed graph

import random
import math

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import networkx as nx
import sys
from pathlib import Path
from typing import Optional

try:
    from streamlit_plotly_events import plotly_events
except Exception:
    plotly_events = None

# parent `web/` on sys.path for api_client / i18n imports
sys.path.insert(0, str(Path(__file__).parent.parent))
from api_client import APIClient
from i18n import t


def render(api_client: APIClient):
    
    st.markdown(t("topology_description"))
    
    # Get topology data
    try:
        topology = api_client.get_topology(max_nodes=500)
        if not topology:
            st.info(t("no_assets"))
            return
    except Exception as e:
        st.error(f"{t('error')}: {e}")
        return
    
    nodes = topology.get("nodes", [])
    edges = topology.get("edges", [])
    
    if not nodes:
        st.info(t("no_assets"))
        return
    
    # Build node map
    node_map = {n['id']: n for n in nodes}
    if "topology_selected_node" not in st.session_state:
        st.session_state.topology_selected_node = None
    
    # Statistics
    stats = topology.get("stats", {})
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric(t("total_assets"), len(nodes))
    with col2:
        st.metric(t("edge_count"), len(edges))
    with col3:
        avg_degree = round(len(edges) * 2 / len(nodes), 1) if nodes else 0
        st.metric(t("avg_degree"), avg_degree)
    
    st.divider()
    
    # filter
    st.markdown(f"### 🔍 {t('filter_by_type')}")
    
    # Get all types and subnets
    all_types = sorted(set(n.get('type', 'unknown') for n in nodes))
    all_subnets = sorted(set(get_subnet(n.get('ip', '')) for n in nodes if n.get('ip')))
    
    col1, col2, col3 = st.columns(3)
    with col1:
        selected_types = st.multiselect(t("asset_type"), all_types, default=[])
    with col2:
        selected_subnet = st.selectbox(t("subnet"), [t("all")] + all_subnets)
    with col3:
        layout_algo = st.selectbox(
            t("layout_algorithm"),
            ["spring", "circular", "hierarchical", "random"],
            format_func=lambda x: {
                "spring": t("layout_spring"),
                "circular": t("layout_circular"),
                "hierarchical": t("layout_hierarchical"),
                "random": t("layout_random")
            }.get(x, x)
        )
    
    # Apply filters
    filtered_nodes = nodes
    if selected_types:
        filtered_nodes = [n for n in filtered_nodes if n.get('type') in selected_types]
    if selected_subnet != t("all"):
        filtered_nodes = [n for n in filtered_nodes if get_subnet(n.get('ip', '')) == selected_subnet]
    
    # Filter edges (retain only edges with both endpoints in filtered nodes)
    filtered_node_ids = {n['id'] for n in filtered_nodes}
    filtered_edges = [e for e in edges 
                     if e.get('source') in filtered_node_ids and e.get('target') in filtered_node_ids]
    
    if not filtered_nodes:
        st.warning("没有符合条件的节点")
        return
    
    st.divider()
    
    # Two-column layout: picture on the left and information on the right
    col_graph, col_info = st.columns([4, 1])
    selected_node_id = st.session_state.get("topology_selected_node")
    if selected_node_id and selected_node_id not in filtered_node_ids:
        selected_node_id = None
        st.session_state.topology_selected_node = None
    
    with col_graph:
        clicked_node_id = render_topology_graph(
            filtered_nodes,
            filtered_edges,
            layout_algo,
            selected_node_id=selected_node_id
        )
        if clicked_node_id and clicked_node_id in filtered_node_ids and clicked_node_id != selected_node_id:
            st.session_state.topology_selected_node = clicked_node_id
            st.rerun()
    
    with col_info:
        st.markdown(f"### {t('node_details')}")
        
        # Node selection (sync with click selection)
        selectable_ids = [None] + [n['id'] for n in filtered_nodes]
        current_idx = selectable_ids.index(selected_node_id) if selected_node_id in selectable_ids else 0
        chosen_node_id = st.selectbox(
            t("select_node"),
            options=selectable_ids,
            index=current_idx,
            format_func=lambda node_id: (
                f"-- {t('select_node')} --"
                if node_id is None
                else f"{node_map.get(node_id, {}).get('label', node_id[:8])} ({node_map.get(node_id, {}).get('ip', 'N/A')})"
            ),
            key="topology_selectbox_node"
        )
        if chosen_node_id != selected_node_id:
            st.session_state.topology_selected_node = chosen_node_id
            st.rerun()
        
        if chosen_node_id:
            node = node_map.get(chosen_node_id, {})
            if node:
                st.markdown("---")
                st.markdown(f"**ID:** `{node.get('id', 'N/A')[:8]}...`")
                st.markdown(f"**{t('asset_name')}:** {node.get('label', 'N/A')}")
                st.markdown(f"**{t('ip_address')}:** {node.get('ip', 'N/A')}")
                st.markdown(f"**{t('asset_type')}:** {node.get('type', 'unknown')}")
                st.markdown(f"**{t('status')}:** {node.get('status', 'unknown')}")
                
                # Show connection relationship
                connected_edges = [e for e in filtered_edges 
                                  if e.get('source') == chosen_node_id or e.get('target') == chosen_node_id]
                st.markdown(f"**{t('connections')}:** {len(connected_edges)}")
                
                if connected_edges:
                    with st.expander(f"{t('view_connections')} ({len(connected_edges)})"):
                        for e in connected_edges:
                            is_source = e.get('source') == chosen_node_id
                            other_id = e.get('target') if is_source else e.get('source')
                            other = node_map.get(other_id, {})
                            direction = "→" if is_source else "←"
                            rel_type = e.get('type', 'CONNECTS_TO')
                            st.markdown(f"{direction} **{other.get('label', other_id[:8])}** ({rel_type})")
        else:
            st.info(t("select_node_hint"))


def render_topology_graph(nodes, edges, layout_algo="spring", selected_node_id: Optional[str] = None):
    
    if not nodes:
        st.info(t("no_assets"))
        return
    
    # NetworkX calculates layout coordinates
    G = nx.Graph()
    
    for n in nodes:
        G.add_node(n['id'], **n)
    
    for e in edges:
        G.add_edge(e['source'], e['target'], **e)
    
    # Calculate layout
    if len(edges) == 0:
        # Display isolated nodes dispersedly using a grid or circular layout when there are no relationships
        if layout_algo == "circular":
            pos = nx.circular_layout(G)
        else:
            # Use random layout but fixed seed to ensure stability
            random.seed(42)
            pos = {n['id']: (random.uniform(-1, 1), random.uniform(-1, 1)) for n in nodes}
    elif layout_algo == "spring":
        pos = nx.spring_layout(G, k=2/math.sqrt(len(nodes)+1), iterations=50, seed=42)
    elif layout_algo == "circular":
        pos = nx.circular_layout(G)
    elif layout_algo == "hierarchical":
        pos = nx.kamada_kawai_layout(G) if len(nodes) < 100 else nx.spring_layout(G, seed=42)
    else:  # random
        pos = {n['id']: (random.uniform(-1, 1), random.uniform(-1, 1)) for n in nodes}
    
    # color map
    colors = {
        'server': '#3498db',
        'network_device': '#e74c3c',
        'endpoint': '#2ecc71',
        'database': '#9b59b6',
        'web_service': '#f39c12',
        'unknown': '#95a5a6'
    }
    
    fig = go.Figure()
    neighbor_ids = set()
    if selected_node_id:
        neighbor_ids.add(selected_node_id)
        for e in edges:
            if e.get("source") == selected_node_id:
                neighbor_ids.add(e.get("target"))
            elif e.get("target") == selected_node_id:
                neighbor_ids.add(e.get("source"))
    
    # draw edges
    if edges:
        edge_focus_x, edge_focus_y = [], []
        edge_dim_x, edge_dim_y = [], []
        for e in edges:
            source = e.get('source')
            target = e.get('target')
            if source in pos and target in pos:
                x0, y0 = pos[source]
                x1, y1 = pos[target]
                if selected_node_id and (source in neighbor_ids and target in neighbor_ids):
                    edge_focus_x.extend([x0, x1, None])
                    edge_focus_y.extend([y0, y1, None])
                else:
                    edge_dim_x.extend([x0, x1, None])
                    edge_dim_y.extend([y0, y1, None])

        if edge_dim_x:
            fig.add_trace(go.Scatter(
                x=edge_dim_x, y=edge_dim_y,
                mode='lines',
                line=dict(color='rgba(150,150,150,0.15)', width=1),
                hoverinfo='skip',
                showlegend=False
            ))
        if edge_focus_x:
            fig.add_trace(go.Scatter(
                x=edge_focus_x, y=edge_focus_y,
                mode='lines',
                line=dict(color='rgba(70,130,180,0.65)', width=2),
                hoverinfo='skip',
                showlegend=False
            ))

    # draw node
    dim_x, dim_y, dim_custom, dim_color, dim_size, dim_label = [], [], [], [], [], []
    focus_x, focus_y, focus_custom, focus_color, focus_size, focus_label = [], [], [], [], [], []

    for n in nodes:
        node_id = n['id']
        if node_id not in pos:
            continue

        x, y = pos[node_id]
        label = n.get('label', node_id[:8])
        ip = n.get('ip', 'N/A')
        node_type = n.get('type', 'unknown')
        status = n.get('status', 'unknown')
        degree = sum(1 for e in edges if e.get('source') == node_id or e.get('target') == node_id)
        size = 20 + min(degree * 5, 30)
        hover_html = f"<b>{label}</b><br>IP: {ip}<br>Type: {node_type}<br>Status: {status}<br>Connections: {degree}"
        custom = [node_id, hover_html]
        color = colors.get(node_type, colors['unknown'])
        short_label = label[:12]

        if selected_node_id and node_id not in neighbor_ids:
            dim_x.append(x)
            dim_y.append(y)
            dim_custom.append(custom)
            dim_color.append(color)
            dim_size.append(size)
            dim_label.append(short_label)
        else:
            focus_x.append(x)
            focus_y.append(y)
            focus_custom.append(custom)
            focus_color.append(color)
            focus_size.append(size + (6 if node_id == selected_node_id else 0))
            focus_label.append(short_label)

    if dim_x:
        fig.add_trace(go.Scatter(
            x=dim_x, y=dim_y,
            mode='markers+text',
            marker=dict(
                size=dim_size,
                color=dim_color,
                line=dict(width=1, color='rgba(255,255,255,0.3)'),
                opacity=0.2
            ),
            text=dim_label,
            textposition="top center",
            textfont=dict(size=9, color='rgba(51,51,51,0.35)'),
            hovertemplate='%{customdata[1]}<extra></extra>',
            customdata=dim_custom,
            showlegend=False
        ))

    if focus_x:
        fig.add_trace(go.Scatter(
            x=focus_x, y=focus_y,
            mode='markers+text',
            marker=dict(
                size=focus_size,
                color=focus_color,
                line=dict(width=2, color='white'),
                opacity=0.95
            ),
            text=focus_label,
            textposition="top center",
            textfont=dict(size=9, color='#333'),
            hovertemplate='%{customdata[1]}<extra></extra>',
            customdata=focus_custom,
            showlegend=False
        ))
    
    # Update layout
    fig.update_layout(
        showlegend=False,
        xaxis=dict(showgrid=False, showticklabels=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, showticklabels=False, zeroline=False, visible=False),
        margin=dict(l=0, r=0, t=10, b=0),
        height=700,
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        hovermode='closest',
        dragmode='pan'
    )
    
    selected_from_click = None
    if plotly_events:
        click_data = plotly_events(
            fig,
            click_event=True,
            hover_event=False,
            select_event=False,
            override_height=700,
            override_width="100%",
            key="topology_plot_events"
        )
        if click_data:
            clicked = click_data[0]
            customdata = clicked.get("customdata")
            if isinstance(customdata, (list, tuple)) and customdata:
                selected_from_click = customdata[0]
    else:
        st.plotly_chart(fig, use_container_width=True, use_container_height=True)
        st.caption("提示：当前环境未启用点击选点组件，暂时可通过右侧下拉查看节点详情。")
    
    # legend
    st.caption(t("node_size_legend"))
    cols = st.columns(len(colors))
    for i, (type_name, color) in enumerate(colors.items()):
        with cols[i]:
            st.markdown(
                f"<div style='display:flex;align-items:center;'>"
                f"<div style='width:12px;height:12px;background:{color};border-radius:50%;margin-right:5px;'></div>"
                f"<span style='font-size:11px;'>{type_name}</span>"
                f"</div>",
                unsafe_allow_html=True
            )

    return selected_from_click


def get_subnet(ip: str) -> str:
    if not ip or ip == '0.0.0.0':
        return 'unknown'
    parts = ip.split('.')
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0"
    return ip
