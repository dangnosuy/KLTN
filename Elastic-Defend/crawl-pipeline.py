import os
import requests
import json
import time
from datetime import datetime

ES_URL = os.getenv("ES_URL", "https://localhost:9200")
API_KEY = os.environ["ES_API_KEY"]

headers = {
    "Authorization": f"ApiKey {API_KEY}",
    "Content-Type": "application/json"
}

def pull_alerts(since_minutes=5):
    query = {
        "query": {
            "range": {
                "@timestamp": {"gte": f"now-{since_minutes}m"}
            }
        },
        "sort": [{"@timestamp": "desc"}],
        "size": 200
    }
    resp = requests.get(
        f"{ES_URL}/.alerts-security.alerts-default/_search",
        headers=headers,
        json=query,
        verify=False  # lab dùng self-signed cert
    )
    return resp.json()

def extract_fields(alert_hit):
    src = alert_hit["_source"]
    return {
        "timestamp": src.get("@timestamp"),
        "rule_name": src.get("kibana.alert.rule.name"),
        "severity": src.get("kibana.alert.severity"),
        "risk_score": src.get("kibana.alert.risk_score"),
        "host": src.get("host", {}).get("name"),
        "process_name": src.get("process", {}).get("name"),
        "file_path": src.get("file", {}).get("path"),
        "file_hash_sha256": src.get("file", {}).get("hash", {}).get("sha256"),
        "reason": src.get("kibana.alert.reason"),
    }

if __name__ == "__main__":
    data = pull_alerts(since_minutes=60)
    hits = data.get("hits", {}).get("hits", [])
    
    results = [extract_fields(h) for h in hits]
    
    # Lưu thành dataset cho khóa luận
    filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    
    print(f"Đã lưu {len(results)} alert vào {filename}")
