# CodeAlpha Network Sniffer

A Python-based network packet sniffer developed as part of the **CodeAlpha Cyber Security Internship**.

The project uses **Scapy** to capture and analyze live network packets. It displays important packet information such as source IP, destination IP, protocol, ports, packet size, and payload information.

---

## Features

- Live network packet capture
- TCP packet detection and analysis
- UDP packet detection and analysis
- ICMP packet detection and analysis
- ICMPv6 packet detection
- IPv4 and IPv6 packet detection
- ARP packet detection and analysis
- Protocol filtering
- Source and destination IP address display
- Source and destination port display
- Packet size analysis
- Timestamp for captured packets
- Payload inspection
- Readable text payload detection
- Binary/encrypted payload identification
- Packet statistics and capture summary
- Save captured packets as PCAP files
- Configurable packet capture count
- Stop live capture using `CTRL+C`

---

## Technologies Used

- **Python 3**
- **Scapy**
- **Npcap**
- **PowerShell / Command Prompt**
- **Git**
- **GitHub**

---

## Project Structure

```text
CodeAlpha_NetworkSniffer/
│
├── screenshots/
│   ├── tcp_capture.png
│   ├── udp_capture.png
│   ├── icmp_capture.png
│   ├── arp_capture.png
│   └── ipv6_capture.png
│
├── network_sniffer.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Requirements

Before running the project, make sure the following are installed:

- Python 3
- Scapy
- Npcap
- Windows operating system

Install the Python dependency using:

```bash
pip install -r requirements.txt
```

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/GURUMAHESHP/CodeAlpha_NetworkSniffer.git
```

### 2. Open the Project Directory

```bash
cd CodeAlpha_NetworkSniffer
```

### 3. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 4. Install Npcap

On Windows, install **Npcap** to provide packet capture support for Scapy.

Npcap provides the packet capture driver required for live network traffic capture.

---

## Running the Network Sniffer

### Capture Packets

Run:

```bash
python network_sniffer.py
```

The program starts live packet capture.

Press:

```text
CTRL+C
```

to stop the capture.

---

## Capture a Specific Number of Packets

The `-c` option can be used to specify the number of packets to capture.

For example:

```bash
python network_sniffer.py -c 20
```

This captures 20 packets and then automatically stops.

---

## Protocol Filtering

The network sniffer supports the following protocol filters:

```text
all
tcp
udp
icmp
icmpv6
arp
ipv6
```

---

### TCP Filter

Capture only TCP packets:

```bash
python network_sniffer.py -p tcp -c 10
```

Example:

```text
Protocol        : TCP
Source Port     : 443
Destination Port: 54052
Packet Size     : 74 bytes
```

---

### UDP Filter

Capture only UDP packets:

```bash
python network_sniffer.py -p udp -c 10
```

Example:

```text
Protocol        : UDP
Source Port     : 53
Destination Port: 49665
Packet Size     : 219 bytes
```

---

### ICMP Filter

Capture ICMP packets:

```bash
python network_sniffer.py -p icmp -c 5
```

ICMP traffic can be generated using a ping command:

```powershell
ping -4 8.8.8.8
```

The sniffer can detect the ICMP echo request and echo reply packets.

---

### ICMPv6 Filter

Capture ICMPv6 packets:

```bash
python network_sniffer.py -p icmpv6 -c 5
```

---

### ARP Filter

Capture ARP packets:

```bash
python network_sniffer.py -p arp -c 5
```

Example ARP information:

```text
Source IP       : 192.168.29.179
Destination MAC : 00:00:00:00:00:00
Destination IP  : 192.168.29.4
ARP Operation   : Request
Packet Size     : 42 bytes
```

---

### IPv6 Filter

Capture IPv6 packets:

```bash
python network_sniffer.py -p ipv6 -c 10
```

Example:

```text
Network Layer   : IPv6
Source IP       : 2405:201:d039:402f::c0a8:1d01
Destination IP  : 2405:201:d039:402f:c847:6960:95d9:7f18
Protocol        : UDP
Source Port     : 50060
Destination Port: 53
```

---

### Capture All Supported Traffic

To capture all supported network traffic:

```bash
python network_sniffer.py -p all -c 20
```

---

## Saving Captured Packets

Captured packets are saved as a **PCAP file**.

The default output file is:

```text
capture.pcap
```

A custom output filename can also be specified.

Example:

```bash
python network_sniffer.py -c 20 -o my_capture.pcap
```

The generated PCAP file can be opened and analyzed using **Wireshark** or other packet analysis tools.

---

## Packet Information Displayed

For IP-based packets, the sniffer displays information such as:

```text
Timestamp
Network Layer
Source IP
Destination IP
Protocol
Source Port
Destination Port
Packet Size
Payload
```

For ARP packets, relevant information includes:

```text
Source IP
Destination MAC
Destination IP
ARP Operation
Packet Size
```

---

## Payload Analysis

The program checks whether a captured packet contains a payload.

If the payload contains readable text, the program attempts to display it.

Example:

```text
Payload : SEARCH _BBDSP/0.1 DEVICE=0 SERVICE=1
```

If the payload appears to contain binary or encrypted data, the program reports its size instead of displaying unreadable binary content.

Example:

```text
Payload : Binary/Encrypted Data (437 bytes)
```

This provides useful information about the packet while keeping the terminal output readable.

---

## Capture Summary

After packet capture is completed, the program displays a summary of the captured traffic.

Example:

```text
===============================================================
                       CAPTURE SUMMARY
===============================================================

Total Packets   : 20
TCP Packets     : 17
UDP Packets     : 3
ICMP Packets    : 0
ICMPv6 Packets  : 0
ARP Packets     : 0
IPv6 Packets    : 7
Other Packets   : 0

===============================================================
```

The summary provides a quick overview of the types of packets captured during the session.

---

## Testing

The following tests were successfully performed during development.

### TCP Test

Command:

```bash
python network_sniffer.py -p tcp -c 10
```

Result:

```text
Total Packets   : 10
TCP Packets     : 10
```

---

### UDP Test

Command:

```bash
python network_sniffer.py -p udp -c 10
```

Result:

```text
Total Packets   : 10
UDP Packets     : 10
```

---

### ICMP Test

Command:

```bash
python network_sniffer.py -p icmp -c 5
```

Result:

```text
Total Packets   : 5
ICMP Packets    : 5
```

ICMP traffic was generated using:

```powershell
ping -4 8.8.8.8
```

---

### ARP Test

Command:

```bash
python network_sniffer.py -p arp -c 5
```

Result:

```text
Total Packets   : 5
ARP Packets     : 5
```

---

### IPv6 Test

Command:

```bash
python network_sniffer.py -p ipv6 -c 10
```

Result:

```text
Total Packets   : 10
IPv6 Packets    : 10
```

The IPv6 test also successfully detected UDP and ICMPv6 traffic.

---

### PCAP Export Test

Packet capture was successfully saved to:

```text
capture.pcap
```

The PCAP output can be used for further analysis with Wireshark.

---

## Screenshots

Screenshots demonstrating the working project are available in the `screenshots` directory.

The screenshots include examples of:

- TCP packet capture
- UDP packet capture
- ICMP packet capture
- ARP packet capture
- IPv6 packet capture
- Packet statistics
- Protocol filtering
- PCAP generation

---

## Learning Outcomes

This project provided practical experience with:

- Network packet capture
- Network traffic analysis
- TCP/IP networking
- IPv4 networking
- IPv6 networking
- TCP protocol
- UDP protocol
- ICMP protocol
- ICMPv6 protocol
- ARP protocol
- Packet filtering
- Source and destination IP analysis
- Port analysis
- Payload inspection
- PCAP file generation
- Python networking with Scapy
- Npcap-based packet capture
- Basic cybersecurity network monitoring

---

## Use Case

A network sniffer can be useful for educational and authorized cybersecurity activities such as:

- Understanding network traffic
- Learning network protocols
- Troubleshooting network communication
- Inspecting packet structures
- Studying TCP/IP behavior
- Basic network monitoring
- Security education and experimentation

---

## Disclaimer

This project is developed for **educational and cybersecurity learning purposes**.

Only capture and analyze network traffic on systems and networks where you have appropriate permission to do so.

Do not use this tool to intercept or analyze network traffic without authorization.

---

## Author

**Guru Mahesh P**

Cyber Security Intern  
CodeAlpha

---

## Internship Task

**CodeAlpha Cyber Security Internship**

**Task:** Network Sniffer

The project demonstrates practical implementation of network packet capture and analysis using Python and Scapy.