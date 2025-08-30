#!/usr/bin/env python3
"""
SigPloit v3.0 - Full Telecom Pentest Suite
"""

from ss7.interception import SS7Interception
from gtp.interception import GTPInterception
from diameter.interception import VoLTEInterceptor
from sip.mitm import SIPMITM
from sip.rtphijack import RTPHijacker
from 5g.nas_intercept import NAS5GInterceptor
from colorama import init
from pyfiglet import figlet_format

init()

class SigPloit:
    def __init__(self):
        self.ss7 = SS7Interception("127.0.0.1")
        self.gtp = GTPInterception("192.168.88.1")
        self.volte = VoLTEInterceptor("192.168.88.2", "192.168.88.3")
        self.sip_mitm = SIPMITM("192.168.88.4", "192.168.88.5")
        self.rtp_hijack = RTPHijacker("192.168.88.5")
        self.nas_5g = NAS5GInterceptor("192.168.100.1", "192.168.100.2")

    def display_banner(self):
        print(figlet_format("SigPloit", font="slant"))
        print("5G/IMS/SS7 Exploitation Framework\n")

    def main_menu(self):
        while True:
            self.display_banner()
            print("1. SS7 SMS Interception")
            print("2. GTP SMS Interception (4G)")
            print("3. VoLTE Call Interception (Diameter)")
            print("4. SIP MITM (IMS)")
            print("5. RTP Hijacking (Call Audio)")
            print("6. 5G NAS Interception")
            print("7. Exit")

            choice = input("sig> ")
            if choice == "1":
                self.ss7.intercept_sms(input("IMSI: "))
            elif choice == "2":
                self.gtp.intercept_gtp_sms(input("IMSI: "))
            elif choice == "3":
                self.volte.intercept_calls(input("IMSI: "))
                self.volte.sniff_volte()
            elif choice == "4":
                self.sip_mitm.start_mitm()
            elif choice == "5":
                self.rtp_hijack.hijack_rtp()
            elif choice == "6":
                self.nas_5g.intercept_nas(input("SUPI (e.g., imsi-123...): "))
                self.nas_5g.sniff_nas()
            elif choice == "7":
                exit()
            else:
                print("[!] Invalid choice")

if __name__ == "__main__":
    SigPloit().main_menu()
