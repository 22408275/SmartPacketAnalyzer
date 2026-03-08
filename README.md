# Smart Packet Analyzer

A Python-based network analyzer that captures live TCP packets, tracks top talkers, and detects suspicious activity.  
This project demonstrates real-time packet monitoring, alert generation, and terminal-based data visualization, making it practical for cybersecurity and networking enthusiasts.

---

## Features
- Captures live TCP packets using **Scapy**
- Displays connections in a live terminal table using **Rich**
- Tracks the **Top 5 source IPs** by packet count
- Detects **high ports** and **repeated connections**
- Logs all alerts to `alerts.log` for later analysis
- Terminal-based **visual dashboard** with live bar charts

---

## Dependencies
- Python **3.11+**
- [Scapy](https://scapy.net/)
- [Rich](https://rich.readthedocs.io/)

Install dependencies with:

```bash
pip install -r requirements.txt
```   

## How to Run

Open a terminal in the project folder and run:

```bash
py -3.11 analyzer.py
```   

## Screenshots
The screenshot below shows the live terminal table with TCP connections, Top Talkers, and alerts detected by the analyzer:
![Smart Packet Analyzer Table](screenshot_table.png)