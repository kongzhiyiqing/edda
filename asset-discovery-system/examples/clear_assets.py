#!/usr/bin/env python3
# Clear all asset data

import requests
import sys

API_URL = "http://localhost:8000"

def clear_all_assets():
    try:
        # Get all assets
        resp = requests.get(f"{API_URL}/api/v1/assets?limit=1000", timeout=10)
        if resp.status_code != 200:
            print(f"[ERROR] 获取资产失败: {resp.status_code}")
            return False
        
        data = resp.json()
        assets = data.get('items', [])
        
        if not assets:
            print("[INFO] 数据库中没有资产")
            return True
        
        print(f"[INFO] 发现 {len(assets)} 个资产，准备删除...")
        
        deleted = 0
        for asset in assets:
            asset_id = asset.get('id')
            if asset_id:
                del_resp = requests.delete(f"{API_URL}/api/v1/assets/{asset_id}", timeout=5)
                if del_resp.status_code in (200, 204):
                    deleted += 1
                    print(f"  [OK] 删除: {asset.get('name', 'N/A')} ({asset_id[:8]}...)")
                else:
                    print(f"  [FAIL] 删除失败: {asset_id[:8]}...")
        
        print(f"\n[INFO] 完成: 成功删除 {deleted}/{len(assets)} 个资产")
        return True
        
    except Exception as e:
        print(f"[ERROR] {e}")
        return False

def main():
    print("=" * 60)
    print("  清空资产数据")
    print("=" * 60)
    
    # confirm
    confirm = input("\n确定要删除所有资产吗？此操作不可恢复！\n输入 'yes' 继续: ")
    if confirm.lower() != 'yes':
        print("[CANCEL] 已取消")
        return
    
    # Check API
    try:
        resp = requests.get(f"{API_URL}/health", timeout=5)
        if resp.status_code != 200:
            raise Exception("API 未就绪")
    except Exception as e:
        print(f"[ERROR] 无法连接到 API: {e}")
        print("请确保服务已启动: docker-compose up -d")
        sys.exit(1)
    
    print()
    clear_all_assets()
    
    print("\n[INFO] 请刷新 Web 界面查看效果")

if __name__ == "__main__":
    main()
