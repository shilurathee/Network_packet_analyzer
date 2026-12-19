# Network Packet Analyzer

Analyze a recorded PCAP or a live capture with six intrusion detection rules. Scapy parses packets, DuckDB stores connections and alerts, and a Streamlit dashboard lets you inspect flagged sources.

## Run the sample offline

From PowerShell with Python installed, run the following commands. If Npcap is restricted to administrators, use an elevated terminal.

```powershell
git clone https://github.com/shilurathee/Network_packet_analyzer.git
cd Network_packet_analyzer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py --pcap test_traffic.pcap --no-enrich --no-dashboard
```

Expect **six alerts** from the bundled capture with default settings. This run needs no API keys. Each analysis replaces the connections and alerts in the selected database, which defaults to `test.duckdb`. Use `--db` to keep separate runs.

To inspect the saved results, start the dashboard from the same directory. Set `IDS_DB_PATH` to the database path if you used a custom location.

```powershell
python -m streamlit run dashboard.py
```

## Investigate an alert

Start with the source IP, time window, severity and packet count. Check the underlying traffic before deciding whether the activity is suspicious.

| Rule | What to review |
| --- | --- |
| Port scan | Distinct destination ports contacted by one source |
| SYN flood | Repeated SYNs with incomplete handshakes |
| ICMP flood | Bursts of echo requests, including possible monitoring traffic |
| ARP spoofing | Conflicting MAC addresses claiming the same IP |
| DNS tunneling | Large queries with unusual names or subdomain patterns |
| Malformed TCP flags | Packets carrying both SYN and FIN |

See [detection thresholds](config.py) and [MITRE ATT&CK mapping notes](docs/mitre-mapping.md). Some mappings are approximate. The SYN+FIN rule has no assigned technique.

## Optional features

- **Live capture** requires capture privileges and an authorized network. Run `python main.py --help` for interface, packet count and timeout options.
- **Enrichment** uses settings from [.env.example](.env.example). Copy it to a local `.env` and configure only the services you need. AbuseIPDB lookups and the dashboard's VirusTotal button can send public IP addresses to external services. For local GeoIP, set `GEOIP_DB_PATH` and leave HTTP fallback disabled.
- **Experimental anomaly detection** uses an optional Isolation Forest model. In the [latest synthetic evaluation](docs/ml-results.md), the model missed all four novel attack types. Rules remain enabled by default. Follow the [training guide](docs/ml-guide.md) and load only trusted local models.

## Tests and evaluation

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The default suite excludes network tests. The [rule evaluation](docs/results.md) documents two false positives on noisy synthetic traffic. The [benchmarks](docs/benchmarks.md) cover parser performance.

## Project structure

| Path | Purpose |
| --- | --- |
| [main.py](main.py) and [scapy_scan.py](scapy_scan.py) | Command line, capture and parsing |
| [detector.py](detector.py) and [alerts.py](alerts.py) | Detection logic and alert records |
| [dashboard.py](dashboard.py) and [enrichment/](enrichment/) | Alert review, reputation and geolocation |
| [ml/](ml/) | Optional model training and scoring |
| [tools/](tools/) and [tests/](tests/) | Synthetic captures, evaluation and regression tests |

## References

This project's design is grounded in established intrusion detection research:

- Denning, D. E. (1987). *An Intrusion-Detection Model.* IEEE Transactions on Software Engineering, SE-13(2), 222–232.
- Garcia-Teodoro, P., Diaz-Verdejo, J., Maciá-Fernández, G., & Vázquez, E. (2009). *Anomaly-based network intrusion detection: Techniques, systems and challenges.* Computers & Security, 28(1–2), 18–28.
- Roesch, M. (1999). *Snort: Lightweight Intrusion Detection for Networks.* Proceedings of LISA '99, 229–238.
- Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest.* Proceedings of the 8th IEEE International Conference on Data Mining, 413–422.
- Strom, B. E., Applebaum, A., Miller, D. P., Nickels, K. C., Pennington, A. G., & Thomas, C. B. (2018). *MITRE ATT&CK: Design and Philosophy.* MITRE Corporation.
- Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* Proceedings of ICISSP 2018, 108–116.

---

## ⚠️ Disclaimer

This tool is built for educational purposes and controlled lab/testing environments only. Only run live capture or attack simulations on networks and systems you own or have explicit permission to test.

---

## 🤝 Contributing

This is currently a solo academic project, but suggestions and issues are welcome — feel free to open an issue or submit a PR.

---

## License

MIT License

## Author

**Romansh Rathee**
[GitHub](https://github.com/shilurathee) • [LinkedIn](https://linkedin.com/in/romansh-rathee)
