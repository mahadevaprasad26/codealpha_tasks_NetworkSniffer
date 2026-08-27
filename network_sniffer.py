from scapy.all import (
    sniff,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    Raw,
    wrpcap
)

from datetime import datetime
import argparse


# ============================================================
# GLOBAL STATISTICS
# ============================================================

packet_count = 0

tcp_count = 0
udp_count = 0
icmp_count = 0
icmpv6_count = 0
arp_count = 0
ipv6_count = 0
other_count = 0

captured_packets = []


# ============================================================
# DISPLAY HEADER
# ============================================================

def display_header(protocol_filter):

    print("\n" + "=" * 75)
    print("                 CODEALPHA NETWORK SNIFFER")
    print("=" * 75)
    print("Live network packet capture and analysis")
    print(f"Protocol Filter : {protocol_filter.upper()}")
    print("Press CTRL+C to stop the capture")
    print("=" * 75)


# ============================================================
# ANALYZE PAYLOAD
# ============================================================

def analyze_payload(packet):

    if not packet.haslayer(Raw):
        return "No payload"

    payload = packet[Raw].load

    # Try to decode payload as readable text
    try:

        text = payload.decode("utf-8", errors="strict")

        printable = sum(
            c.isprintable() or c in "\r\n\t"
            for c in text
        )

        if len(text) > 0 and printable / len(text) > 0.8:

            return (
                text[:100]
                .replace("\n", " ")
                .replace("\r", " ")
            )

    except UnicodeDecodeError:
        pass

    # Binary or encrypted payload
    return f"Binary/Encrypted Data ({len(payload)} bytes)"


# ============================================================
# DETECT PACKET PROTOCOL
# ============================================================

def get_protocol(packet):

    # --------------------------------------------------------
    # ARP
    # --------------------------------------------------------

    if packet.haslayer(ARP):
        return "ARP"

    # --------------------------------------------------------
    # IPv4
    # --------------------------------------------------------

    if packet.haslayer(IP):

        # ICMP
        if packet.haslayer(ICMP):
            return "ICMP"

        # TCP
        if packet.haslayer(TCP):
            return "TCP"

        # UDP
        if packet.haslayer(UDP):
            return "UDP"

        return "IPv4"

    # --------------------------------------------------------
    # IPv6
    # --------------------------------------------------------

    if packet.haslayer(IPv6):

        ipv6_layer = packet[IPv6]

        # ICMPv6 uses Next Header = 58
        if ipv6_layer.nh == 58:
            return "ICMPv6"

        # TCP over IPv6
        if packet.haslayer(TCP):
            return "TCP"

        # UDP over IPv6
        if packet.haslayer(UDP):
            return "UDP"

        return "IPv6"

    # --------------------------------------------------------
    # Other
    # --------------------------------------------------------

    return "OTHER"


# ============================================================
# PACKET ANALYSIS
# ============================================================

def analyze_packet(packet):

    global packet_count
    global tcp_count
    global udp_count
    global icmp_count
    global icmpv6_count
    global arp_count
    global ipv6_count
    global other_count

    packet_count += 1

    captured_packets.append(packet)

    timestamp = datetime.now().strftime("%H:%M:%S")

    print("\n" + "-" * 75)
    print(f"PACKET #{packet_count}")
    print("-" * 75)

    print(f"Timestamp       : {timestamp}")

    # ========================================================
    # ARP
    # ========================================================

    if packet.haslayer(ARP):

        arp_count += 1

        arp_layer = packet[ARP]

        print("Protocol        : ARP")
        print(f"Source MAC      : {arp_layer.hwsrc}")
        print(f"Source IP       : {arp_layer.psrc}")
        print(f"Destination MAC : {arp_layer.hwdst}")
        print(f"Destination IP  : {arp_layer.pdst}")

        if arp_layer.op == 1:
            print("ARP Operation   : Request")

        elif arp_layer.op == 2:
            print("ARP Operation   : Reply")

        else:
            print(f"ARP Operation   : {arp_layer.op}")

    # ========================================================
    # IPv4
    # ========================================================

    elif packet.haslayer(IP):

        ip_layer = packet[IP]

        print("Network Layer   : IPv4")
        print(f"Source IP       : {ip_layer.src}")
        print(f"Destination IP  : {ip_layer.dst}")

        # ----------------------------------------------------
        # TCP
        # ----------------------------------------------------

        if packet.haslayer(TCP):

            tcp_count += 1

            tcp_layer = packet[TCP]

            print("Protocol        : TCP")
            print(f"Source Port     : {tcp_layer.sport}")
            print(f"Destination Port: {tcp_layer.dport}")

        # ----------------------------------------------------
        # UDP
        # ----------------------------------------------------

        elif packet.haslayer(UDP):

            udp_count += 1

            udp_layer = packet[UDP]

            print("Protocol        : UDP")
            print(f"Source Port     : {udp_layer.sport}")
            print(f"Destination Port: {udp_layer.dport}")

        # ----------------------------------------------------
        # ICMP
        # ----------------------------------------------------

        elif packet.haslayer(ICMP):

            icmp_count += 1

            print("Protocol        : ICMP")

        # ----------------------------------------------------
        # Other IPv4
        # ----------------------------------------------------

        else:

            other_count += 1

            print(f"Protocol        : IPv4 ({ip_layer.proto})")

    # ========================================================
    # IPv6
    # ========================================================

    elif packet.haslayer(IPv6):

        ipv6_count += 1

        ipv6_layer = packet[IPv6]

        print("Network Layer   : IPv6")
        print(f"Source IP       : {ipv6_layer.src}")
        print(f"Destination IP  : {ipv6_layer.dst}")

        # ----------------------------------------------------
        # ICMPv6
        # ----------------------------------------------------

        if ipv6_layer.nh == 58:

            icmpv6_count += 1

            print("Protocol        : ICMPv6")

        # ----------------------------------------------------
        # TCP over IPv6
        # ----------------------------------------------------

        elif packet.haslayer(TCP):

            tcp_count += 1

            tcp_layer = packet[TCP]

            print("Protocol        : TCP")
            print(f"Source Port     : {tcp_layer.sport}")
            print(f"Destination Port: {tcp_layer.dport}")

        # ----------------------------------------------------
        # UDP over IPv6
        # ----------------------------------------------------

        elif packet.haslayer(UDP):

            udp_count += 1

            udp_layer = packet[UDP]

            print("Protocol        : UDP")
            print(f"Source Port     : {udp_layer.sport}")
            print(f"Destination Port: {udp_layer.dport}")

        # ----------------------------------------------------
        # Other IPv6
        # ----------------------------------------------------

        else:

            other_count += 1

            print(
                f"Protocol        : IPv6 "
                f"(Next Header {ipv6_layer.nh})"
            )

    # ========================================================
    # OTHER / NON-IP
    # ========================================================

    else:

        other_count += 1

        print("Protocol        : Other")

    # ========================================================
    # PACKET SIZE
    # ========================================================

    print(f"Packet Size     : {len(packet)} bytes")

    # ========================================================
    # PAYLOAD
    # ========================================================

    payload = analyze_payload(packet)

    print(f"Payload         : {payload}")


# ============================================================
# CAPTURE SUMMARY
# ============================================================

def display_summary():

    print("\n\n" + "=" * 75)
    print("                       CAPTURE SUMMARY")
    print("=" * 75)

    print(f"Total Packets   : {packet_count}")
    print(f"TCP Packets     : {tcp_count}")
    print(f"UDP Packets     : {udp_count}")
    print(f"ICMP Packets    : {icmp_count}")
    print(f"ICMPv6 Packets  : {icmpv6_count}")
    print(f"ARP Packets     : {arp_count}")
    print(f"IPv6 Packets    : {ipv6_count}")
    print(f"Other Packets   : {other_count}")

    print("=" * 75)


# ============================================================
# START SNIFFER
# ============================================================

def start_sniffer(
    packet_limit=None,
    output_file=None,
    protocol_filter="all"
):

    display_header(protocol_filter)

    try:

        # ====================================================
        # BPF FILTER
        # ====================================================

        if protocol_filter == "tcp":

            bpf_filter = "tcp"

        elif protocol_filter == "udp":

            bpf_filter = "udp"

        elif protocol_filter == "icmp":

            bpf_filter = "icmp"

        elif protocol_filter == "icmpv6":

            bpf_filter = "icmp6"

        elif protocol_filter == "arp":

            bpf_filter = "arp"

        elif protocol_filter == "ipv6":

            bpf_filter = "ip6"

        else:

            # Capture all traffic
            bpf_filter = None

        # ====================================================
        # PACKET CAPTURE
        # ====================================================

        if packet_limit is None:

            sniff(
                filter=bpf_filter,
                prn=analyze_packet,
                store=False
            )

        else:

            sniff(
                filter=bpf_filter,
                prn=analyze_packet,
                store=False,
                count=packet_limit
            )

    except KeyboardInterrupt:

        print("\n\nCapture stopped by user.")

    except PermissionError:

        print("\nERROR: Administrator privileges are required.")
        print("Please run VS Code or PowerShell as Administrator.")

    except Exception as error:

        print(f"\nERROR: {error}")

    finally:

        # ====================================================
        # SAVE CAPTURE
        # ====================================================

        if output_file and captured_packets:

            try:

                wrpcap(
                    output_file,
                    captured_packets
                )

                print(
                    f"\nCapture saved to: {output_file}"
                )

            except Exception as error:

                print(
                    f"\nCould not save PCAP file: {error}"
                )

        # ====================================================
        # SUMMARY
        # ====================================================

        display_summary()


# ============================================================
# MAIN PROGRAM
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="CodeAlpha Basic Network Sniffer"
    )

    # ========================================================
    # PACKET COUNT
    # ========================================================

    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited)"
    )

    # ========================================================
    # OUTPUT FILE
    # ========================================================

    parser.add_argument(
        "-o",
        "--output",
        default="capture.pcap",
        help="PCAP output file name"
    )

    # ========================================================
    # PROTOCOL FILTER
    # ========================================================

    parser.add_argument(
        "-p",
        "--protocol",
        choices=[
            "all",
            "tcp",
            "udp",
            "icmp",
            "icmpv6",
            "arp",
            "ipv6"
        ],
        default="all",
        help=(
            "Protocol filter: all, tcp, udp, icmp, "
            "icmpv6, arp, or ipv6"
        )
    )

    args = parser.parse_args()

    # ========================================================
    # PACKET LIMIT
    # ========================================================

    if args.count > 0:

        packet_limit = args.count

    else:

        packet_limit = None

    # ========================================================
    # START SNIFFER
    # ========================================================

    start_sniffer(
        packet_limit=packet_limit,
        output_file=args.output,
        protocol_filter=args.protocol
    )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()