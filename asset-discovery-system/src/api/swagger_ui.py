# /docs The page has one layer and a Chinese and English switch button is added.

import json
from fastapi.openapi.docs import get_swagger_ui_html

# translation dictionary
SWAGGER_TRANSLATIONS = {
    "zh": {"title": "虚拟资产发现 API 文档", "switch": "切换语言", "zh": "中文", "en": "English"},
    "en": {"title": "Virtual Asset Discovery API", "switch": "Switch Language", "zh": "中文", "en": "English"}
}


def get_bilingual_swagger_ui_html(openapi_url: str, title: str, **kwargs) -> str:
    # Add switching to Swagger
    # Pull default HTML
    html = get_swagger_ui_html(
        openapi_url=openapi_url,
        title=title,
        swagger_js_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js",
        swagger_css_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css",
        swagger_favicon_url="https://fastapi.tiangolo.com/img/favicon.png",
    )
    
    # HTML to str
    html_str = html.body.decode('utf-8') if hasattr(html, 'body') else str(html)
    
    # Insert language switch button code
    lang_switch_html = '''
    <div style="position:fixed;top:15px;right:20px;z-index:10000;display:flex;gap:8px;align-items:center;background:white;padding:8px 12px;border-radius:20px;box-shadow:0 2px 8px rgba(0,0,0,0.15);">
        <span style="font-size:13px;color:#666;">🌐</span>
        <button id="btn-zh" onclick="switchLang('zh')" style="padding:5px 12px;border:1px solid #49cc90;background:#49cc90;color:white;border-radius:12px;cursor:pointer;font-size:12px;">中文</button>
        <button id="btn-en" onclick="switchLang('en')" style="padding:5px 12px;border:1px solid #49cc90;background:white;color:#49cc90;border-radius:12px;cursor:pointer;font-size:12px;">English</button>
    </div>
    <script>
        let currentLang = localStorage.getItem('swagger-lang') || 'zh';
        function switchLang(lang) {
            localStorage.setItem('swagger-lang', lang);
            location.reload();
        }
        function updateButtons() {
            document.getElementById('btn-zh').style.background = currentLang === 'zh' ? '#49cc90' : 'white';
            document.getElementById('btn-zh').style.color = currentLang === 'zh' ? 'white' : '#49cc90';
            document.getElementById('btn-en').style.background = currentLang === 'en' ? '#49cc90' : 'white';
            document.getElementById('btn-en').style.color = currentLang === 'en' ? 'white' : '#49cc90';
        }
        document.addEventListener('DOMContentLoaded', updateButtons);
    </script>
    '''
    
    # body end plug button
    html_str = html_str.replace('</body>', lang_switch_html + '</body>')
    
    return html_str
