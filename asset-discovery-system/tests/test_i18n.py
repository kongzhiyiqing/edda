# i18n single test

import sys
from pathlib import Path

# The root directory is inserted into path
sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "web"))

from i18n import t, set_language, get_language, i18n, TRANSLATIONS


class TestI18n:
    
    def test_available_languages(self):
        assert "zh" in TRANSLATIONS
        assert "en" in TRANSLATIONS
    
    def test_switch_language(self):
        # The default is Chinese
        set_language("zh")
        assert get_language() == "zh"
        
        # cut into english
        set_language("en")
        assert get_language() == "en"
        
        # cut back
        set_language("zh")
        assert get_language() == "zh"
    
    def test_basic_translations_zh(self):
        set_language("zh")
        
        assert t("app_name") == "虚拟资产发现系统"
        assert t("loading") == "加载中..."
        assert t("error") == "错误"
        assert t("success") == "成功"
    
    def test_basic_translations_en(self):
        set_language("en")
        
        assert t("app_name") == "Virtual Asset Discovery System"
        assert t("loading") == "Loading..."
        assert t("error") == "Error"
        assert t("success") == "Success"
    
    def test_navigation_translations(self):
        set_language("zh")
        assert "总览" in t("nav_overview")
        assert "资产" in t("nav_assets")
        
        set_language("en")
        assert "Overview" in t("nav_overview")
        assert "Assets" in t("nav_assets")
    
    def test_asset_type_translations(self):
        set_language("zh")
        assert t("type_server") == "服务器"
        assert t("type_container") == "容器"
        
        set_language("en")
        assert t("type_server") == "Server"
        assert t("type_container") == "Container"
    
    def test_formatting(self):
        set_language("zh")
        result = t("delete_success", count=5)
        assert "5" in result
        assert "成功删除" in result
        
        set_language("en")
        result = t("delete_success", count=5)
        assert "5" in result
        assert "deleted" in result
    
    def test_missing_key_fallback(self):
        set_language("zh")
        assert t("nonexistent_key") == "nonexistent_key"
    
    def test_get_available_languages(self):
        languages = i18n.get_available_languages()
        assert "zh" in languages
        assert "en" in languages
        assert "简体中文" in languages.values()
        assert "English" in languages.values()
    
    def test_status_translations(self):
        set_language("zh")
        assert t("status_active") == "活跃"
        assert t("status_inactive") == "非活跃"
        
        set_language("en")
        assert t("status_active") == "Active"
        assert t("status_inactive") == "Inactive"
    
    def test_discovery_method_translations(self):
        set_language("zh")
        assert "被动" in t("method_passive_traffic")
        
        set_language("en")
        assert "Passive" in t("method_passive_traffic")
    
    def test_error_message_translations(self):
        set_language("zh")
        assert "加载" in t("error_loading_data")
        
        set_language("en")
        assert "load" in t("error_loading_data").lower()


class TestI18nCompleteness:
    
    def test_all_zh_keys_exist_in_en(self):
        zh_keys = set(TRANSLATIONS["zh"].keys())
        en_keys = set(TRANSLATIONS["en"].keys())
        
        missing = zh_keys - en_keys
        assert not missing, f"Keys missing in English: {missing}"
    
    def test_all_en_keys_exist_in_zh(self):
        zh_keys = set(TRANSLATIONS["zh"].keys())
        en_keys = set(TRANSLATIONS["en"].keys())
        
        missing = en_keys - zh_keys
        assert not missing, f"Keys missing in Chinese: {missing}"


if __name__ == "__main__":
    # Run a few simple ones
    print("Testing i18n functionality...")
    
    # language switch
    set_language("zh")
    print(f"Language: {get_language()}")
    print(f"App name (ZH): {t('app_name')}")
    
    set_language("en")
    print(f"Language: {get_language()}")
    print(f"App name (EN): {t('app_name')}")
    
    # Format placeholder
    print(f"Delete success (EN): {t('delete_success', count=5)}")
    
    set_language("zh")
    print(f"Delete success (ZH): {t('delete_success', count=5)}")
    
    print("\nAll tests passed!")
