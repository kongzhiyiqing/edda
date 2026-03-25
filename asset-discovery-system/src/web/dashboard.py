# Streamlit entrypoint

import logging
from typing import Optional

import streamlit as st

# i18n
from i18n import t, set_language, get_language, i18n

# Page configuration
st.set_page_config(
    page_title=t("app_name"),
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# page modules + API client
import sys
from pathlib import Path

# make sibling imports work when launched as a script
sys.path.insert(0, str(Path(__file__).parent))

from page_modules import overview, assets, statistics, topology, discovery, settings
from api_client import APIClient

# sidebar routing
PAGES = {
    "overview": {
        "title": t("nav_overview"),
        "icon": "📊",
        "function": overview.render
    },
    "assets": {
        "title": t("nav_assets"),
        "icon": "🖥️",
        "function": assets.render
    },
    "statistics": {
        "title": t("nav_statistics"),
        "icon": "📈",
        "function": statistics.render
    },
    "topology": {
        "title": t("nav_topology"),
        "icon": "🕸️",
        "function": topology.render
    },
    "discovery": {
        "title": t("nav_discovery"),
        "icon": "🔍",
        "function": discovery.render
    },
    "settings": {
        "title": t("nav_settings"),
        "icon": "⚙️",
        "function": settings.render
    }
}


def init_session_state():
    if "api_client" not in st.session_state:
        # API address: environment variable or configuration
        import os
        api_url = os.environ.get("API_BASE_URL", st.session_state.get("api_url", "http://localhost:8000"))
        st.session_state.api_client = APIClient(api_url)
    
    if "current_page" not in st.session_state:
        st.session_state.current_page = "overview"
    
    if "refresh_data" not in st.session_state:
        st.session_state.refresh_data = False
    
    if "selected_asset" not in st.session_state:
        st.session_state.selected_asset = None
    
    # Language initialization
    if "language" not in st.session_state:
        st.session_state.language = "zh"
        set_language("zh")
    else:
        # Align with the language in the session
        set_language(st.session_state.language)


def render_language_selector():
    languages = {
        "zh": "🇨🇳 简体中文",
        "en": "🇬🇧 English"
    }
    
    current_lang = get_language()
    
    with st.expander("🌐 Language / 语言"):
        selected_lang = st.radio(
            t("select_language"),
            options=list(languages.keys()),
            format_func=lambda x: languages[x],
            index=list(languages.keys()).index(current_lang) if current_lang in languages else 0,
            key="language_selector"
        )
        
        if selected_lang != current_lang:
            st.session_state.language = selected_lang
            set_language(selected_lang)
            st.success(t("language_changed", language=languages[selected_lang]))
            st.rerun()


def render_sidebar():
    with st.sidebar:
        # title
        st.title(t("app_title"))
        st.markdown("---")
        
        # language switch
        render_language_selector()
        st.markdown("---")
        
        # Update page title (according to current language)
        global PAGES
        PAGES = {
            "overview": {
                "title": t("nav_overview"),
                "icon": "📊",
                "function": overview.render
            },
            "assets": {
                "title": t("nav_assets"),
                "icon": "🖥️",
                "function": assets.render
            },
            "statistics": {
                "title": t("nav_statistics"),
                "icon": "📈",
                "function": statistics.render
            },
            "topology": {
                "title": t("nav_topology"),
                "icon": "🕸️",
                "function": topology.render
            },
            "discovery": {
                "title": t("nav_discovery"),
                "icon": "🔍",
                "function": discovery.render
            },
            "settings": {
                "title": t("nav_settings"),
                "icon": "⚙️",
                "function": settings.render
            }
        }
        
        # Navigation menu
        st.subheader(t("navigation"))
        
        for page_id, page_info in PAGES.items():
            if st.button(
                page_info["title"],
                key=f"nav_{page_id}",
                use_container_width=True,
                type="primary" if st.session_state.current_page == page_id else "secondary"
            ):
                st.session_state.current_page = page_id
                st.session_state.selected_asset = None
                st.rerun()
        
        st.markdown("---")
        
        # Check if the API is working
        st.subheader(t("connection_status"))
        try:
            health = st.session_state.api_client.health_check()
            if health.get("status") == "healthy":
                st.success(t("api_connected"))
            else:
                st.error(t("api_error"))
        except Exception:
            st.error(t("api_disconnected"))
        
        # Change API address
        with st.expander(t("api_settings")):
            new_url = st.text_input(
                t("api_base_url"),
                value=st.session_state.api_client.base_url,
                key="api_url_input"
            )
            if st.button(t("update"), key="update_api_url"):
                st.session_state.api_client = APIClient(new_url)
                st.success(t("api_updated"))
                st.rerun()
        
        st.markdown("---")
        
        # refresh button
        if st.button(f"🔄 {t('refresh')}", use_container_width=True):
            st.session_state.refresh_data = True
            st.rerun()
        
        # footer
        st.markdown("---")
        st.caption(t("footer_copyright"))
        st.caption(f"{t('version')} 1.0.0")


def main():
    # session default value
    init_session_state()
    
    # Render sidebar
    render_sidebar()
    
    # Get current page
    current_page = st.session_state.current_page
    
    # Render page content
    if current_page in PAGES:
        page_info = PAGES[current_page]
        
        # Set page title
        st.header(page_info["title"])
        
        # render page
        try:
            page_info["function"](st.session_state.api_client)
        except Exception as e:
            logger.error(f"Error rendering page {current_page}: {e}")
            st.error(f"{t('error')}: {str(e)}")
            st.info(t("info"))
    else:
        st.error(f"{t('error')}: {current_page}")
    
    # reset refresh flag
    if st.session_state.refresh_data:
        st.session_state.refresh_data = False


if __name__ == "__main__":
    main()
