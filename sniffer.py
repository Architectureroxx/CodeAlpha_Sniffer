#!/usr/bin/env python3
import sys
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def packet_callback(packet):
    # Check if the captured packet has an IP layer mapping
    if not packet.haslayer(IP):
        return

    # Extract foundational network layers
    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    ttl = ip_layer.ttl
    
    # Identify protocol names and inner metrics
    protocol = "UNKNOWN"
    info_metrics = ""
    payload_raw = None

    if packet.haslayer(TCP):
        protocol = "TCP"
        tcp_layer = packet[TCP]
        info_metrics = f"Src Port: {tcp_layer.sport} -> Dst Port: {tcp_layer.dport} | Flags: {tcp_layer.flags}"
        if packet.haslayer(Raw):
            payload_raw = packet[Raw].load

    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp_layer = packet[UDP]
        info_metrics = f"Src Port: {udp_layer.sport} -> Dst Port: {udp_layer.dport}"
        if packet.haslayer(Raw):
            payload_raw = packet[Raw].load

    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        icmp_layer = packet[ICMP]
        info_metrics = f"Type: {icmp_layer.type} | Code: {icmp_layer.code}"
        if packet.haslayer(Raw):
            payload_raw = packet[Raw].load

    # --- DISPLAY ENGINE INTERFACE ---
    print("\n" + "="*80)
    print(f"[+] NEW PACKET CAPTURED | PROTOCOL: {protocol}")
    print("-"*80)
    print(f"    Route Matrix : {src_ip} ----> {dst_ip}")
    print(f"    IP Details   : TTL={ttl} | Length={ip_layer.len} bytes")
    
    if info_metrics:
        print(f"    Proto Layer  : {info_metrics}")
        
    if payload_raw:
        print("    Payload Data :")
        try:
            # Decode payload strings cleanly if they contain readable text asset sequences
            decoded_text = payload_raw.decode('utf-8', errors='replace').strip()
            # Truncate output to prevent spamming the console block layout
            if len(decoded_text) > 200:
                decoded_text = decoded_text[:200] + " ... [TRUNCATED]"
            
            # Indent payload layout nicely
            for line in decoded_text.splitlines():
                if line.strip():
                    print(f"        | {line}")
        except Exception:
            # Fallback output representation if data contains binary hex sequences
            print(f"        | [Binary Data Structure: {len(payload_raw)} bytes]")
    else:
        print("    Payload Data : None")
    print("="*80)

def main():
    print("""
    ======================================================================
      Arch-Sniff Engine Active | Initializing Passive Traffic Capture Node
      Listening globally across standard network interface links...
      Press Ctrl+C to terminate execution cleanly.
    ======================================================================
    """)
    
    try:
        # Start sniffing pipeline. 
        # store=0 ensures the program runs in low-memory mode by discarding packets after printing.
        sniff(prn=packet_callback, store=0)
    except PermissionError:
        print("[-] Execution Blocked: Administrator/Root privileges are required to open raw socket layers.", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[+] Arch-Sniff engine shut down successfully.")
        sys.exit(0)

if __name__ == "__main__":
    main()