import sys
import time
from scapy.all import *

class ReplayEngine:
    def __init__(self, config, log_callback=None, progress_callback=None):
        self.pcap_path = config['pcap']
        self.mode = config['mode']  # 'client' or 'server'
        self.local_ip = config['local_ip']
        self.remote_ip = config['remote_ip']
        self.interface = config.get('interface', None)
        self.timeout = config.get('timeout', 5)
        
        # Callbacks for UI updates (CLI or GUI)
        self.log = log_callback if log_callback else print
        self.update_progress = progress_callback if progress_callback else lambda x, y: None
        
        self.stop_flag = False

    def get_pcap_roles(self, packets):
        """
        Identify the original Client/Server IPs from the PCAP 
        based on the very first IP packet found.
        """
        for pkt in packets:
            if IP in pkt:
                return pkt[IP].src, pkt[IP].dst
        raise ValueError("No IP packets found in PCAP.")

    def rewrite_packet(self, pkt, original_src):
        """
        Clones the packet, updates IPs/MACs to live values, 
        and removes checksums so Scapy recalculates them.
        """
        new_pkt = pkt.copy()
        
        # Rewrite IP Layer
        if IP in new_pkt:
            if new_pkt[IP].src == original_src:
                new_pkt[IP].src = self.local_ip
                new_pkt[IP].dst = self.remote_ip
            else:
                new_pkt[IP].src = self.remote_ip
                new_pkt[IP].dst = self.local_ip
            del new_pkt[IP].chksum

        # Rewrite Transport Layer (Force Checksum Recalc)
        if TCP in new_pkt: del new_pkt[TCP].chksum
        elif UDP in new_pkt: del new_pkt[UDP].chksum
        
        # Clean Ethernet Layer (Let Scapy handle MACs)
        if Ether in new_pkt:
            del new_pkt[Ether].src
            del new_pkt[Ether].dst
            
        return new_pkt

    def stop(self):
        self.stop_flag = True

    def run(self):
        self.log(f"[*] Loading PCAP: {self.pcap_path}...")
        try:
            packets = rdpcap(self.pcap_path)
        except Exception as e:
            self.log(f"[!] Error loading PCAP: {e}")
            return

        total_packets = len(packets)
        try:
            orig_client, orig_server = self.get_pcap_roles(packets)
        except ValueError as e:
            self.log(str(e))
            return
        
        # Determine roles relative to the PCAP
        if self.mode == "client":
            my_pcap_ip, peer_pcap_ip = orig_client, orig_server
        else:
            my_pcap_ip, peer_pcap_ip = orig_server, orig_client

        self.log(f"[*] Role: {self.mode.upper()}")
        self.log(f"[*] Mapping: {my_pcap_ip} -> {self.local_ip}")
        self.log("--- Starting Lock-Step Simulation ---")

        packet_index = 0
        for pkt in packets:
            if self.stop_flag:
                self.log("[!] Stopped by user.")
                break

            packet_index += 1
            self.update_progress(packet_index, total_packets)

            if IP not in pkt:
                continue

            if pkt[IP].src == my_pcap_ip:
                # -- MY TURN TO SEND --
                new_pkt = self.rewrite_packet(pkt, my_pcap_ip)
                try:
                    send(new_pkt, verbose=False, iface=self.interface)
                    self.log(f"[{packet_index}] SENT packet to {self.remote_ip}")
                except Exception as e:
                    self.log(f"[!] Send Error: {e}")
            
            elif pkt[IP].src == peer_pcap_ip:
                # -- MY TURN TO WAIT --
                self.log(f"[{packet_index}] WAITING for peer...")
                
                # Strict filter: Only accept packets from Remote IP to Local IP
                filter_str = f"src host {self.remote_ip} and dst host {self.local_ip}"
                
                captured = sniff(filter=filter_str, count=1, timeout=self.timeout, iface=self.interface)
                
                if not captured:
                    self.log(f"[!] TIMEOUT waiting for packet #{packet_index}")
                    # In a strict lock-step, we abort here. 
                    # Comment out the next line if you want to skip and keep going.
                    return 
                else:
                    self.log(f"[{packet_index}] RECEIVED packet from {self.remote_ip}")

        self.log("[*] Conversation Finished.")
        self.update_progress(total_packets, total_packets)