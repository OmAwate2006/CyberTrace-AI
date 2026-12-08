import urllib.request
import collections

u = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})

counts = collections.Counter()
first_portscan_line = None
line_idx = 0

with urllib.request.urlopen(req, timeout=30) as res:
    # read lines
    header = res.readline().decode('utf-8', errors='ignore')
    for line_bytes in res:
        line_idx += 1
        line = line_bytes.decode('utf-8', errors='ignore').strip()
        if not line:
            continue
        label = line.split(',')[-1].strip()
        counts[label] += 1
        if label == "PortScan" and first_portscan_line is None:
            first_portscan_line = line_idx
        if counts["PortScan"] >= 2000 and counts["BENIGN"] >= 2000:
            break
        if line_idx >= 50000:
            break

print(f"Read {line_idx} lines.")
print(f"First PortScan at line: {first_portscan_line}")
print("Label distribution:", dict(counts))
