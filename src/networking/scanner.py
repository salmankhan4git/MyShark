from concurrent.futures import ThreadPoolExecutor, as_completed
from time import sleep
from threading import Lock
from networking.nicknames import Nicknames
from tools.utils import *
from constants import *
from models.device import Device
from enums import DeviceType
from scapy.all import sniff, DHCP, BOOTP, Ether, ARP, srp
from tools.utils import threaded, good_mac

class Scanner():
    def __init__(self, _parent):
        self.parent = _parent
        self.iface = get_default_iface()
        self.device_count = 25
        self.max_threads = 48
        self.__ping_done = 0
        self.__ping_lock = Lock()
        self.__ping_responses = set()
        self.__ping_arp_results = []
        self.devices = []
        self.old_ips = {}
        self.router = {}
        self.ips = []
        self.me = {}
        self.perfix = None
        self.qt_progress_signal = int
        self.qt_log_signal = print
    
    def generate_ips(self):
        self.ips = [f'{self.perfix}.{i}' for i in range(1, 255)]

    def init(self):
        """
        Intializing Scanner
        """
        self.iface = get_iface_by_name(self.iface.name)
        self.devices = []

        self.router_ip = get_gateway_ip(self.iface.name)
        self.router_mac = get_gateway_mac(self.iface.ip, self.router_ip)

        self.my_ip = get_my_ip(self.iface.name)
        self.my_mac = good_mac(self.iface.mac)
        
        self.perfix = self.my_ip.rsplit(".", 1)[0]
        self.generate_ips()
    
    def flush_arp(self):
        """
        Flush ARP cache
        """
        arp_cmd = terminal(CMD_ARP_CACHE_FLUSH)

        # terminal() returns None on CalledProcessError — treat that the
        # same as the known "incorrect parameter" case and fall back.
        needs_fallback = arp_cmd is None or 'The parameter is incorrect' in arp_cmd

        if needs_fallback:
            result = terminal(CMD_ARP_CACHE_FLUSH_NEW)
            if result is None:
                print('[Scanner] ARP cache flush failed via both arp.exe and netsh.')

    def add_me(self):
        """
        Get My info and append to self.devices
        """
        self.me = Device(
            ip = self.my_ip,
            mac = self.my_mac,
            vendor = get_vendor(self.my_mac),
            dtype = DeviceType.OWNER,
            name = '',
            admin = True
        )
        
        self.devices.insert(0, self.me)

    def add_router(self):
        """
        Get Gateway info and append to self.devices
        """
        self.router = Device(
            ip = self.router_ip,
            mac = self.router_mac,
            vendor = get_vendor(self.router_mac),
            dtype = DeviceType.ROUTER,
            name = '',
            admin = True
        )

        self.devices.insert(0, self.router)

    def devices_appender(self, scan_result):
        """
        Append scan results to self.devices
        """
        nicknames = Nicknames()

        self.devices = []
        unique = []

        # Sort by last part of ip xxx.xxx.x.y
        scan_result = sorted(
            scan_result,
            key=lambda i:int(i[0].split('.')[-1])
        )
        
        for ip, mac in scan_result:
            mac = good_mac(mac)

            # Skip me or router and duplicated devices
            if ip in [self.router_ip, self.my_ip] or mac in unique:
                continue
            
            # update same device with new ip
            if self.old_ips.get(mac, ip) != ip:
                self.old_ips[mac] = ip
                unique.append(mac)

            self.devices.append(
                Device(
                    ip = ip,
                    mac = mac,
                    vendor = get_vendor(mac),
                    dtype = DeviceType.USER,
                    name = nicknames.get_name(mac),
                    admin = False
                )
            )
        
        # Remove device with old ip
        for device in self.devices[:]:
            mac, ip = device.mac, device.ip
            if self.old_ips.get(mac, ip) != ip:
                self.devices.remove(device)

        present_macs = {d.mac for d in self.devices}
        for mac in set(self.parent.watched_devices.keys()) - present_macs:
            window = self.parent.device_windows.get(mac)
            if window and window.device:
                self.devices.append(window.device)
        
        # Re-create devices old ips dict
        self.old_ips = {d.mac: d.ip for d in self.devices}

        self.add_me()
        self.add_router()

        print(f'Scanner found {len(self.devices)} devices: {self.devices}')

        # Clear arp cache to avoid duplicates next time
        if unique:
            self.flush_arp()
    
    def arping_cache(self):
        """
        Showing system arp cache after pinging
        """
        # Correct scan result when working with specific interface
        scan_result = terminal(CMD_ARP_CACHE(self.my_ip))
        
        if not scan_result:
            if not self.__ping_arp_results:
                print('ARP error has been caught!')
            self.devices_appender(self.__ping_arp_results)
            return

        clean_result = [line.split()[:2] for line in scan_result.split('\n') if line.split()]
        clean_result.extend(self.__ping_arp_results)
        responses_by_mac = {
            good_mac(mac): (ip, mac)
            for ip, mac in clean_result
        }
        self.devices_appender(list(responses_by_mac.values()))
    
    def _batch_arp_scan(self, ips, passes=3, chunk_size=48, chunk_gap=0.05, pass_gap=0.3):
        """
        Send targeted Scapy ARP requests in small chunks instead of one huge
        burst. A single srp() call carrying 200+ requests at once loses many
        replies on real Wi-Fi (AP/Npcap buffering can't keep up) — chunking
        plus multiple passes catches devices the previous single-burst
        version consistently missed.
        """
        target_ips = list(ips)
        responses_by_mac = {}

        if not target_ips:
            return []

        for attempt in range(passes):
            if attempt:
                sleep(pass_gap)

            for start in range(0, len(target_ips), chunk_size):
                chunk = target_ips[start:start + chunk_size]
                arp_requests = [
                    Ether(dst='ff:ff:ff:ff:ff:ff') / ARP(pdst=ip)
                    for ip in chunk
                ]
                arp_responses, _ = srp(
                    arp_requests,
                    iface=self.iface.name,
                    verbose=0,
                    timeout=2.5
                )

                for _, response in arp_responses:
                    ip, mac = response[ARP].psrc, response[ARP].hwsrc
                    responses_by_mac[good_mac(mac)] = (ip, mac)

                if chunk_gap:
                    sleep(chunk_gap)

        return list(responses_by_mac.values())

    def arp_scan(self):
        """
        Fast scan: targeted, chunked Scapy ARP requests only (no ICMP).
        """
        self.init()
        self.generate_ips()
        self.devices_appender(self._batch_arp_scan(self.ips))

    def ping_scan(self):
        """
        Thorough scan: ICMP-ping every host first. A device that replies to
        ping forces Windows' own network stack to ARP-resolve it, which
        populates the OS ARP cache far more reliably than a Scapy broadcast
        burst. arping_cache() (called right after this by the caller) then
        reads that OS cache to get MACs for everything that answered.
        Any host that stayed silent on ICMP (some devices/firewalls block
        it) still gets one chunked ARP pass as a fallback so it isn't lost.
        """
        self.init()
        self.generate_ips()

        self.__ping_responses = set()
        self.__ping_done = 0

        total = len(self.ips)
        self.qt_progress_signal(0)

        with ThreadPoolExecutor(self.max_threads) as executor:
            futures = [executor.submit(self.ping, ip) for ip in self.ips]
            for done, _ in enumerate(as_completed(futures), start=1):
                self.qt_progress_signal(int(done / total * self.device_count))

        unanswered = [ip for ip in self.ips if ip not in self.__ping_responses]
        self.__ping_arp_results = self._batch_arp_scan(unanswered) if unanswered else []

        self.qt_progress_signal(self.device_count)

        return True

    def ping(self, ip):
        """
        Ping a specific ip with native command "ping -n"
        """
        ping_result = terminal(CMD_PING_DEVICE(ip))
        with self.__ping_lock:
            if ping_result is not None:
                self.__ping_responses.add(ip)
            self.__ping_done += 1

class DhcpSniffer:
    def __init__(self, iface):
        self.iface = iface
        self.hostnames = {}  # mac -> hostname

    @threaded
    def start(self):
        sniff(
            filter="udp and (port 67 or port 68)",
            prn=self._handle_packet,
            store=0,
            iface=self.iface.name
        )

    def _handle_packet(self, pkt):
        if DHCP not in pkt or Ether not in pkt:
            return

        mac = good_mac(pkt[Ether].src)
        opts = {opt[0]: opt[1] for opt in pkt[DHCP].options if isinstance(opt, tuple)}
        hostname = opts.get('hostname')

        if hostname:
            if isinstance(hostname, bytes):
                hostname = hostname.decode(errors='ignore')
            self.hostnames[mac] = hostname