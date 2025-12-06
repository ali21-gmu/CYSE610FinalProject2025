import json
import time
from geoip2.database import Reader
from typing import Dict, Any, List
from netaddr import IPSet, IPNetwork, IPAddress
from alert_parser import parse_eve_file, normalize_timestamp, get_alert_summary
import matplotlib.pyplot as plt

EVE_PATH = "/home/ubuntu/Downloads/testlogs/eve.json" # Change path as needed
OUTPUT_PATH = "/home/ubuntu/Downloads/testlogs/eve_enriched.json" # Change path as needed
GEO_DB_PATH = "/home/ubuntu/Downloads/GeoLite2-City_database/GeoLite2-City.mmdb"
BLOCKLIST_FILE_ET = "/home/ubuntu/Downloads/blocklist/emerging-Block-IPs.txt"
BLOCKLIST_FILE_SPH = "/home/ubuntu/Downloads/blocklist/spamhaus-Drop.txt"

def load_blocklist(path) -> IPSet:
    """
    Load blocklisted IPs/subnets into an IPSet.
    """
    blocklist = IPSet()
    try:
    	with open(path, "r", encoding="utf-8") as f:
    		for line in f:
    			line = line.strip()
    			if line and not line.startswith("#"):
    				blocklist.add(IPNetwork(line))
    except FileNotFoundError:
    	print(f"[WARN] File not found: {file}")

    print(f"[INFO] Loaded {len(blocklist)} blocklisted entries.")
    return blocklist

def get_geoip(reader: Reader, ip: str) -> Dict[str, str]:
    try:
        response = reader.city(ip)
        return {
            "country": response.country.name or "Unknown",
            "city": response.city.name or "Unknown"
        }
    except Exception:
        return {"country": "Unknown", "city": "Unknown"}

def risk_score(severity: int, src_ip: str, dest_ip: str, ET_blocklist: IPSet, SPH_blocklist: IPSet) -> int:
    """
    Compute risk score for an alert, considering severity and blocklists.
    """
    if severity == 1:
        risk = 50
    elif severity == 2:
    	risk = 30
    else:
    	risk = 15

    # Convert to IPAddress objects
    src = IPAddress(src_ip) if src_ip else None
    dest = IPAddress(dest_ip) if dest_ip else None

    # Check blocklists
    if (src and src in ET_blocklist) or (dest and dest in ET_blocklist):
        risk += 25
    if (src and src in SPH_blocklist) or (dest and dest in SPH_blocklist):
        risk += 25

    return risk

def enrich_alert(event: Dict[str, Any], reader: Reader, ET_blocklist: IPSet, SPH_blocklist: IPSet) -> Dict[str, Any]:
    summary = get_alert_summary(event)
    src_ip = summary["src_ip"]
    dest_ip = summary["dest_ip"]
    geo = get_geoip(reader, src_ip) if src_ip else {"country": "Unknown", "city": "Unknown"}

    event["geoip"] = geo
    event["risk_score"] = risk_score(
        summary["severity"], src_ip, dest_ip, ET_blocklist, SPH_blocklist
    )

    return event

def process_eve_file():
	reader = Reader(GEO_DB_PATH)
	ET_blocklist = load_blocklist(BLOCKLIST_FILE_ET)
	SPH_blocklist = load_blocklist(BLOCKLIST_FILE_SPH)

	time_list = []
	latency_list = []
	batch_list = []
	enriched_count = 0
	batch_latency_sum = 0.0
	batch_count = 0
	with open(OUTPUT_PATH, "w", encoding="utf-8") as out:
		start_time = time.time()
		for event in parse_eve_file(EVE_PATH):
			init_time = time.time()
			enriched = enrich_alert(event, reader, ET_blocklist, SPH_blocklist)
			end_time = time.time()
			enriched["metrics"] = {"latency_ms": round((end_time - init_time) * 1000, 2)} # Calculate enrichment latency
			out.write(json.dumps(enriched) + "\n")
			latency_list.append(round((end_time - init_time) * 1000, 2))
			enriched_count += 1
			batch_latency_sum += round((end_time - init_time) * 1000, 2)
			batch_count += 1

			# Append per 100 alerts
			if batch_count == 100:
				batch_avg = batch_latency_sum / batch_count
				batch_list.append(batch_avg)
				time_list.append(round((end_time - start_time) * 1000, 2))
				batch_latency_sum = 0.0
				batch_count = 0

	avg_latency = sum(latency_list) / enriched_count
	print(f"[INFO] Enriched {enriched_count} alerts → {OUTPUT_PATH}")
	print(f"Average Latency (ms): {avg_latency}")
	plt.plot(time_list, batch_list, marker='o')
	plt.title("Latency Over Time")
	plt.xlabel("Time (ms)")
	plt.ylabel("Latency (ms)")
	plt.grid(True)
	plt.show()

if __name__ == "__main__":
    process_eve_file()
