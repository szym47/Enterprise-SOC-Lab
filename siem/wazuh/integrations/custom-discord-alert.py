#!/var/ossec/framework/python/bin/python3
import sys
import json
import requests


def main():
    # argumenty przekazywane przez Wazuh: [1] plik JSON z alertem, [2] api_key (pusty), [3] hook_url
    alert_file = sys.argv[1]
    hook_url = sys.argv[3]

    with open(alert_file, "r", encoding="utf-8") as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    groups = rule.get("groups", [])
    if "vulnerability-detector" in groups:
        return
    agent = alert.get("agent", {})

    level = rule.get("level", 0)
    rule_id = rule.get("id", "N/A")
    description = rule.get("description", "Brak opisu")
    mitre_ids = ", ".join(rule.get("mitre", {}).get("id", [])) or "Brak"
    agent_name = agent.get("name", "N/A")
    agent_ip = agent.get("ip", "N/A")
    timestamp = alert.get("timestamp", "N/A")

    # Czerwony dla Level >= 12, pomaranczowy dla Level 10-11
    color = 0xE74C3C if level >= 12 else 0xE67E22

    payload = {
        "username": "Wazuh SIEM",
        "embeds": [
            {
                "title": f"SOC Alert | Level {level} | Rule {rule_id}",
                "description": description,
                "color": color,
                "fields": [
                    {"name": "Agent", "value": f"{agent_name} ({agent_ip})", "inline": True},
                    {"name": "MITRE ATT&CK", "value": mitre_ids, "inline": True},
                    {"name": "Timestamp", "value": timestamp, "inline": False},
                ],
                "footer": {"text": "Enterprise-SOC-Lab | Automated SOAR Alerting"},
            }
        ],
    }

    requests.post(hook_url, json=payload, timeout=10)


if __name__ == "__main__":
    main()