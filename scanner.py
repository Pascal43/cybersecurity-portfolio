#!/usr/bin/env python3
"""
Advanced Network Security Scanner
Comprehensive network scanning and security analysis tool.
"""

import socket
import threading
import time
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple, Optional
import json
import csv
from datetime import datetime
from pathlib import Path

import nmap
import scapy.all as scapy
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.panel import Panel
import netaddr

class NetworkScanner:
    """Advanced network security scanner with multiple scanning capabilities."""
    
    def __init__(self):
        self.console = Console()
        self.nm = nmap.PortScanner()
        self.scan_results = {}
        self.vulnerabilities = []
        self.network_map = {}
        
        # Common ports to scan
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5900, 8080, 8443
        ]
        
        # Service signatures
        self.service_signatures = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            111: "RPC",
            135: "RPC",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            1723: "PPTP",
            3306: "MySQL",
            3389: "RDP",
            5900: "VNC",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt"
        }
    
    def scan_network_range(self, network_range: str, max_hosts: int = 254) -> List[str]:
        """Scan a network range to discover active hosts."""
        self.console.print(f"\n🔍 [cyan]Scanning network range: {network_range}[/cyan]")
        
        try:
            # Use nmap for host discovery
            self.nm.scan(hosts=network_range, arguments='-sn -n')
            active_hosts = []
            
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    active_hosts.append(host)
                    if len(active_hosts) >= max_hosts:
                        break
            
            self.console.print(f"✅ [green]Found {len(active_hosts)} active hosts[/green]")
            return active_hosts
            
        except Exception as e:
            self.console.print(f"❌ [red]Error scanning network: {str(e)}[/red]")
            return []
    
    def scan_ports(self, target: str, ports: List[int] = None, timeout: int = 3) -> Dict[int, str]:
        """Scan specific ports on a target host."""
        if ports is None:
            ports = self.common_ports
        
        open_ports = {}
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    service = self.service_signatures.get(port, "Unknown")
                    return port, service
                return None
            except:
                return None
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            future_to_port = {executor.submit(scan_port, port): port for port in ports}
            
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    port, service = result
                    open_ports[port] = service
        
        return open_ports
    
    def detect_os_fingerprint(self, target: str) -> str:
        """Attempt to detect the operating system of the target."""
        try:
            # Use nmap for OS detection
            self.nm.scan(hosts=target, arguments='-O --osscan-guess')
            
            if target in self.nm.all_hosts():
                os_info = self.nm[target].get('osmatch', [])
                if os_info:
                    return os_info[0].get('name', 'Unknown')
            
            return "Unknown"
        except:
            return "Unknown"
    
    def scan_vulnerabilities(self, target: str, open_ports: Dict[int, str]) -> List[Dict]:
        """Scan for common vulnerabilities based on open ports."""
        vulnerabilities = []
        
        # Check for common misconfigurations
        for port, service in open_ports.items():
            if port == 22 and service == "SSH":
                # Check SSH version
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(5)
                    sock.connect((target, 22))
                    banner = sock.recv(1024).decode('utf-8', errors='ignore')
                    sock.close()
                    
                    if "OpenSSH" in banner and "7.0" in banner:
                        vulnerabilities.append({
                            'port': port,
                            'service': service,
                            'vulnerability': 'Potential SSH downgrade attack vulnerability',
                            'severity': 'Medium',
                            'description': 'SSH version may be vulnerable to downgrade attacks'
                        })
                except:
                    pass
            
            elif port == 80 and service == "HTTP":
                # Check for HTTP security headers
                try:
                    import requests
                    response = requests.get(f"http://{target}", timeout=5)
                    headers = response.headers
                    
                    if 'X-Frame-Options' not in headers:
                        vulnerabilities.append({
                            'port': port,
                            'service': service,
                            'vulnerability': 'Missing X-Frame-Options header',
                            'severity': 'Low',
                            'description': 'Site may be vulnerable to clickjacking attacks'
                        })
                    
                    if 'X-Content-Type-Options' not in headers:
                        vulnerabilities.append({
                            'port': port,
                            'service': service,
                            'vulnerability': 'Missing X-Content-Type-Options header',
                            'severity': 'Low',
                            'description': 'Site may be vulnerable to MIME type sniffing'
                        })
                except:
                    pass
            
            elif port == 3389 and service == "RDP":
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'vulnerability': 'RDP exposed to network',
                    'severity': 'High',
                    'description': 'Remote Desktop Protocol is accessible from network'
                })
        
        return vulnerabilities
    
    def perform_arp_scan(self, network_range: str) -> List[Dict]:
        """Perform ARP scan to discover hosts and their MAC addresses."""
        self.console.print(f"\n🔍 [cyan]Performing ARP scan on {network_range}[/cyan]")
        
        try:
            # Create ARP request packet
            arp_request = scapy.ARP(pdst=network_range)
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast/arp_request
            
            # Send packet and capture response
            answered_list = scapy.srp(arp_request_broadcast, timeout=3, verbose=False)[0]
            
            hosts = []
            for element in answered_list:
                host_info = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'vendor': self.get_vendor_from_mac(element[1].hwsrc)
                }
                hosts.append(host_info)
            
            return hosts
            
        except Exception as e:
            self.console.print(f"❌ [red]Error in ARP scan: {str(e)}[/red]")
            return []
    
    def get_vendor_from_mac(self, mac_address: str) -> str:
        """Get vendor information from MAC address."""
        # This is a simplified version - in a real implementation,
        # you would query a MAC vendor database
        mac_prefixes = {
            '00:50:56': 'VMware',
            '00:0c:29': 'VMware',
            '00:1a:11': 'Google',
            '00:16:3e': 'Xen',
            '52:54:00': 'QEMU',
            '08:00:27': 'VirtualBox'
        }
        
        mac_prefix = ':'.join(mac_address.split(':')[:3])
        return mac_prefixes.get(mac_prefix, 'Unknown')
    
    def create_network_map(self, hosts: List[Dict]) -> Dict:
        """Create a network topology map."""
        network_map = {
            'scan_time': datetime.now().isoformat(),
            'total_hosts': len(hosts),
            'hosts': {},
            'topology': {
                'gateways': [],
                'servers': [],
                'workstations': [],
                'network_devices': []
            }
        }
        
        for host in hosts:
            ip = host['ip']
            mac = host['mac']
            vendor = host['vendor']
            
            # Categorize hosts based on vendor and IP
            if 'VMware' in vendor or 'VirtualBox' in vendor:
                category = 'virtual_machines'
            elif any(device in vendor.lower() for device in ['cisco', 'juniper', 'hp', 'dell']):
                category = 'network_devices'
            else:
                category = 'workstations'
            
            network_map['hosts'][ip] = {
                'mac': mac,
                'vendor': vendor,
                'category': category,
                'ports': {},
                'os': 'Unknown',
                'vulnerabilities': []
            }
        
        return network_map
    
    def comprehensive_scan(self, target: str) -> Dict:
        """Perform a comprehensive security scan of a target."""
        self.console.print(f"\n🎯 [bold yellow]Starting comprehensive scan of {target}[/bold yellow]")
        
        scan_result = {
            'target': target,
            'scan_time': datetime.now().isoformat(),
            'open_ports': {},
            'os_detection': 'Unknown',
            'vulnerabilities': [],
            'recommendations': []
        }
        
        # Port scan
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task("Scanning ports...", total=len(self.common_ports))
            
            open_ports = self.scan_ports(target)
            scan_result['open_ports'] = open_ports
            
            progress.update(task, completed=len(self.common_ports))
        
        # OS detection
        self.console.print("🔍 [cyan]Detecting operating system...[/cyan]")
        scan_result['os_detection'] = self.detect_os_fingerprint(target)
        
        # Vulnerability scan
        if open_ports:
            self.console.print("🔍 [cyan]Scanning for vulnerabilities...[/cyan]")
            scan_result['vulnerabilities'] = self.scan_vulnerabilities(target, open_ports)
        
        # Generate recommendations
        scan_result['recommendations'] = self.generate_recommendations(scan_result)
        
        return scan_result
    
    def generate_recommendations(self, scan_result: Dict) -> List[str]:
        """Generate security recommendations based on scan results."""
        recommendations = []
        
        open_ports = scan_result['open_ports']
        vulnerabilities = scan_result['vulnerabilities']
        
        # Port-based recommendations
        if 22 in open_ports:
            recommendations.append("Consider implementing SSH key-based authentication")
            recommendations.append("Disable root login over SSH")
        
        if 23 in open_ports:
            recommendations.append("Disable Telnet service - use SSH instead")
        
        if 3389 in open_ports:
            recommendations.append("Restrict RDP access to specific IP ranges")
            recommendations.append("Enable Network Level Authentication for RDP")
        
        if 80 in open_ports and 443 not in open_ports:
            recommendations.append("Redirect HTTP traffic to HTTPS")
        
        # Vulnerability-based recommendations
        for vuln in vulnerabilities:
            if vuln['severity'] == 'High':
                recommendations.append(f"Immediately address {vuln['vulnerability']}")
            elif vuln['severity'] == 'Medium':
                recommendations.append(f"Plan to address {vuln['vulnerability']}")
        
        return recommendations
    
    def display_scan_results(self, scan_result: Dict):
        """Display scan results in a formatted table."""
        self.console.print(f"\n📊 [bold green]Scan Results for {scan_result['target']}[/bold green]")
        
        # Open ports table
        if scan_result['open_ports']:
            ports_table = Table(title="Open Ports and Services")
            ports_table.add_column("Port", style="cyan")
            ports_table.add_column("Service", style="green")
            ports_table.add_column("Status", style="yellow")
            
            for port, service in scan_result['open_ports'].items():
                ports_table.add_row(str(port), service, "Open")
            
            self.console.print(ports_table)
        else:
            self.console.print("✅ [green]No open ports detected[/green]")
        
        # OS detection
        self.console.print(f"\n💻 [cyan]Operating System:[/cyan] {scan_result['os_detection']}")
        
        # Vulnerabilities table
        if scan_result['vulnerabilities']:
            vuln_table = Table(title="Detected Vulnerabilities")
            vuln_table.add_column("Port", style="cyan")
            vuln_table.add_column("Service", style="green")
            vuln_table.add_column("Vulnerability", style="red")
            vuln_table.add_column("Severity", style="yellow")
            
            for vuln in scan_result['vulnerabilities']:
                severity_color = {
                    'Low': 'green',
                    'Medium': 'yellow',
                    'High': 'red'
                }.get(vuln['severity'], 'white')
                
                vuln_table.add_row(
                    str(vuln['port']),
                    vuln['service'],
                    vuln['vulnerability'],
                    f"[{severity_color}]{vuln['severity']}[/{severity_color}]"
                )
            
            self.console.print(vuln_table)
        else:
            self.console.print("✅ [green]No vulnerabilities detected[/green]")
        
        # Recommendations
        if scan_result['recommendations']:
            self.console.print("\n💡 [bold yellow]Security Recommendations:[/bold yellow]")
            for i, rec in enumerate(scan_result['recommendations'], 1):
                self.console.print(f"  {i}. {rec}")
    
    def save_scan_report(self, scan_result: Dict, filename: str = None):
        """Save scan results to a file."""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"network_scan_{scan_result['target']}_{timestamp}.json"
        
        report_path = Path("reports") / filename
        report_path.parent.mkdir(exist_ok=True)
        
        with open(report_path, 'w') as f:
            json.dump(scan_result, f, indent=2)
        
        self.console.print(f"📄 [green]Scan report saved to: {report_path}[/green]")
    
    def run(self, target: str = "127.0.0.1") -> Dict:
        """Main method to run the network scanner."""
        self.console.print(f"\n🚀 [bold blue]Starting Network Security Scanner[/bold blue]")
        
        # Perform comprehensive scan
        scan_result = self.comprehensive_scan(target)
        
        # Display results
        self.display_scan_results(scan_result)
        
        # Save report
        self.save_scan_report(scan_result)
        
        return scan_result
    
    def run_demo(self) -> Dict:
        """Run a demonstration scan."""
        self.console.print("\n🎯 [bold yellow]Network Scanner Demo Mode[/bold yellow]")
        
        # Demo scan on localhost
        demo_result = self.comprehensive_scan("127.0.0.1")
        
        # Add demo-specific data
        demo_result['demo_mode'] = True
        demo_result['demo_notes'] = [
            "This is a demonstration scan on localhost",
            "In a real environment, you would scan authorized targets only",
            "Always ensure you have proper authorization before scanning"
        ]
        
        return demo_result
    
    def generate_report(self) -> Dict:
        """Generate a comprehensive network security report."""
        return {
            'module': 'Network Scanner',
            'capabilities': [
                'Port scanning and service detection',
                'OS fingerprinting',
                'Vulnerability assessment',
                'Network topology mapping',
                'ARP scanning',
                'Security recommendations'
            ],
            'last_scan': self.scan_results.get('last_scan', 'No scans performed'),
            'total_scans': len(self.scan_results),
            'vulnerabilities_found': len(self.vulnerabilities)
        }
