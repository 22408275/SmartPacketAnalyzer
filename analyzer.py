# analyzer.py
from scapy.all import sniff, IP, TCP
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, BarColumn, TextColumn
import time

console = Console()
connection_counts = {}
top_talkers = {}
alert_summary = {"High Port": 0, "Repeated Connection": 0}

SUSPICIOUS_PORT_THRESHOLD = 60000
REPEATED_CONNECTION_THRESHOLD = 5

def handle_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

        # Track connections
        conn_key = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"
        connection_counts[conn_key] = connection_counts.get(conn_key, 0) + 1
        top_talkers[src_ip] = top_talkers.get(src_ip, 0) + 1

        # Check alerts
        alert_messages = []
        if src_port > SUSPICIOUS_PORT_THRESHOLD or dst_port > SUSPICIOUS_PORT_THRESHOLD:
            alert_messages.append(f"[ALERT] High port: {src_port}->{dst_port}")
            alert_summary["High Port"] += 1
        if connection_counts[conn_key] > REPEATED_CONNECTION_THRESHOLD:
            alert_messages.append(f"[ALERT] Repeated connection: {conn_key} ({connection_counts[conn_key]} times)")
            alert_summary["Repeated Connection"] += 1

        # Log alerts
        if alert_messages:
            with open("alerts.log", "a") as f:
                for alert in alert_messages:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - {alert}\n")

        # Connection table
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Source IP")
        table.add_column("Destination IP")
        table.add_column("Src Port")
        table.add_column("Dst Port")
        table.add_column("Count")
        table.add_column("Alerts")

        table.add_row(
            src_ip,
            dst_ip,
            str(src_port),
            str(dst_port),
            str(connection_counts[conn_key]),
            "\n".join(alert_messages) if alert_messages else "OK"
        )

        # Top Talkers bar chart
        progress = Progress(
            TextColumn("[bold blue]{task.fields[ip]}"),
            BarColumn(bar_width=20),
            TextColumn("[green]{task.completed} packets"),
            console=console,
            transient=True
        )

        # Alert summary table
        summary_table = Table(title="Alert Summary", header_style="bold red")
        summary_table.add_column("Type")
        summary_table.add_column("Count")
        for alert_type, count in alert_summary.items():
            summary_table.add_row(alert_type, str(count))

        console.clear()
        console.print(table)

        with progress:
            for ip, count in sorted(top_talkers.items(), key=lambda x: x[1], reverse=True)[:5]:
                progress.add_task(description=ip, total=count, completed=count, ip=ip)

        console.print(summary_table)

print("Starting Smart Packet Analyzer with Top Talkers and Alerts... Press Ctrl+C to stop.")
sniff(prn=handle_packet, filter="tcp")