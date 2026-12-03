
# ORCA Network Health Monitor

Understand your connection. Know what to do next.

Real-Time Network Behavior Monitor | CIS 554
Version 1.0

## About ORCA

ORCA Network Health Monitor helps users understand their network performance, identify potential connection problems, and receive easy-to-understand troubleshooting recommendations.

## Authors
Jonielle McDonnough
Jaylen Brockman
Zachary Mosley

## System Requirements

- Windows 10 or 11
- Python 3.13
- Wireshark with TShark and Npcap
- Internet connection for first-time setup

## First-Time Setup

1. Extract all files from ORCA-NetworkHealthMonitor.zip.
2. Open the extracted folder.
3. Double-click ORCA.bat.
4. Follow any instructions for missing prerequisites.
5. Wait for ORCA to open automatically in your browser.

The launcher automatically creates a Python environment and installs the required Python packages.

If Python or Wireshark is missing, install the required software and double-click ORCA.bat again.

### Required Software

Python: https://www.python.org/downloads/

Select "Add Python to PATH" during installation.

Wireshark: https://www.wireshark.org/download.html

Include TShark and Npcap during installation.

## Using ORCA

1. Select Live Monitoring.
2. Select the internet problem you are experiencing.
3. Choose your network adapter and monitoring duration.
4. Start your internet check.
5. Review your results and troubleshooting recommendations.
6. Select View Advanced Details for technical measurements
   and performance graphs.

## Monitoring Options

- Quick Check (30 seconds)
- Extended Check (2 minutes)
- Continuous Monitoring

## Available Network Measurements

- TCP Retransmissions
- Round-Trip Time (RTT)
- Throughput
- Packet Interarrival Time

## Returning Users

Simply double-click ORCA.bat to launch the application.

Keep the Command Prompt window open while using ORCA.

To exit, close the Command Prompt window or press Ctrl+C.

## Privacy and Limitations

Live network measurements are processed locally on your computer. Demo Mode uses simulated network data.

Diagnostic results identify potential network problems and do not guarantee identification of the root cause.

Observed throughput does not represent maximum internet speed. TCP acknowledgment RTT is not necessarily the end-to-end latency of an internet application.

## Online Demo

Explore ORCA without installing any software:

https://orca-network-health-monitor.streamlit.app

## Academic Project

Developed for CIS 554 as part of the Real-Time Network Behavior Monitor project.
