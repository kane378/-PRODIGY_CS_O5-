from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Only process packets that have an IP layer
    if IP in packet:
        ip_layer = packet[IP]
        transport_proto = "Unknown"
        
        # Identify the transport protocol
        if TCP in packet:
            transport_proto = "TCP"
        elif UDP in packet:
            transport_proto = "UDP"
        elif ICMP in packet:
            transport_proto = "ICMP"

        print(f"[+] Source: {ip_layer.src} | Destination: {ip_layer.dst} | Protocol: {transport_proto}")

def main():
    print("🚀 Network Sniffer Started...")
    print("Listening for traffic... (Press Ctrl+C to stop)")
    
    # sniff() runs the capture. 
    # prn=packet_callback calls our function for every packet found.
    # store=0 ensures we don't clog up RAM with thousands of packets.
    sniff(prn=packet_callback, store=0)

if __name__ == "__main__":
    main()