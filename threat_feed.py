#!/usr/bin/env python3
"""
Threat Intelligence Platform
Real-time threat data collection and analysis tools.
"""

import requests
import json
import time
import re
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timedelta
from pathlib import Path
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.panel import Panel
import pandas as pd

class ThreatIntelligence:
    """Advanced threat intelligence and analysis platform."""
    
    def __init__(self):
        self.console = Console()
        self.db_path = Path("data/threat_intelligence.db")
        self.db_path.parent.mkdir(exist_ok=True)
        self.init_database()
        
        # Threat feeds and sources
        self.threat_feeds = {
            'abuseipdb': 'https://api.abuseipdb.com/api/v2/blacklist',
            'virustotal': 'https://www.virustotal.com/vtapi/v2/ip-address/report',
            'alienvault': 'https://otx.alienvault.com/api/v1/indicators/IPv4/',
            'threatfox': 'https://threatfox-api.abuse.ch/api/v1/',
            'urlhaus': 'https://urlhaus-api.abuse.ch/v1/'
        }
        
        # IOC types
        self.ioc_types = {
            'ip': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'domain': r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b',
            'url': r'https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:[\w.])*)?)?',
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'hash': r'\b[A-Fa-f0-9]{32,128}\b'
        }
        
        # Threat categories
        self.threat_categories = {
            'malware': ['trojan', 'virus', 'worm', 'ransomware', 'spyware'],
            'phishing': ['phishing', 'scam', 'fraud', 'fake'],
            'botnet': ['botnet', 'ddos', 'c2', 'command'],
            'exploit': ['exploit', 'vulnerability', 'cve', 'attack'],
            'spam': ['spam', 'unsolicited', 'bulk']
        }
    
    def init_database(self):
        """Initialize the threat intelligence database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create tables
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    threat_type TEXT,
                    confidence_score REAL,
                    first_seen TIMESTAMP,
                    last_seen TIMESTAMP,
                    source TEXT,
                    description TEXT,
                    tags TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threat_feeds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    feed_name TEXT NOT NULL,
                    feed_url TEXT,
                    last_update TIMESTAMP,
                    status TEXT,
                    record_count INTEGER DEFAULT 0
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ioc_analysis (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc TEXT NOT NULL,
                    analysis_result TEXT,
                    risk_score REAL,
                    recommendations TEXT,
                    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.console.print(f"❌ [red]Database initialization error: {str(e)}[/red]")
    
    def extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """Extract Indicators of Compromise from text."""
        iocs = {ioc_type: [] for ioc_type in self.ioc_types.keys()}
        
        for ioc_type, pattern in self.ioc_types.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            iocs[ioc_type] = list(set(matches))  # Remove duplicates
        
        return iocs
    
    def analyze_ioc(self, ioc: str, ioc_type: str) -> Dict:
        """Analyze a single IOC for threat intelligence."""
        analysis = {
            'ioc': ioc,
            'ioc_type': ioc_type,
            'risk_score': 0,
            'threat_indicators': [],
            'reputation': 'Unknown',
            'first_seen': None,
            'last_seen': None,
            'sources': [],
            'recommendations': []
        }
        
        # Basic IOC validation
        if ioc_type == 'ip':
            analysis.update(self.analyze_ip(ioc))
        elif ioc_type == 'domain':
            analysis.update(self.analyze_domain(ioc))
        elif ioc_type == 'url':
            analysis.update(self.analyze_url(ioc))
        elif ioc_type == 'email':
            analysis.update(self.analyze_email(ioc))
        elif ioc_type == 'hash':
            analysis.update(self.analyze_hash(ioc))
        
        return analysis
    
    def analyze_ip(self, ip: str) -> Dict:
        """Analyze an IP address for threats."""
        analysis = {}
        
        # Check if IP is private
        if self.is_private_ip(ip):
            analysis['risk_score'] = 0
            analysis['reputation'] = 'Private IP'
            analysis['recommendations'].append("This is a private IP address")
            return analysis
        
        # Check against local threat database
        db_analysis = self.check_local_threat_db(ip, 'ip')
        if db_analysis:
            analysis.update(db_analysis)
        
        # Basic IP reputation check
        if self.is_suspicious_ip(ip):
            analysis['risk_score'] += 30
            analysis['threat_indicators'].append('Suspicious IP patterns')
        
        return analysis
    
    def analyze_domain(self, domain: str) -> Dict:
        """Analyze a domain for threats."""
        analysis = {}
        
        # Check for suspicious domain patterns
        suspicious_patterns = [
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',  # IP in domain
            r'[a-z]{20,}',  # Very long subdomain
            r'[0-9]{10,}',  # Many numbers
            r'[a-z0-9]{32,}',  # Hash-like
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, domain):
                analysis['risk_score'] += 20
                analysis['threat_indicators'].append(f'Suspicious domain pattern: {pattern}')
        
        # Check for typosquatting
        if self.is_typosquatting(domain):
            analysis['risk_score'] += 40
            analysis['threat_indicators'].append('Potential typosquatting')
        
        return analysis
    
    def analyze_url(self, url: str) -> Dict:
        """Analyze a URL for threats."""
        analysis = {}
        
        # Check for suspicious URL patterns
        suspicious_patterns = [
            r'bit\.ly|tinyurl|goo\.gl',  # URL shorteners
            r'[a-z0-9]{32,}',  # Hash-like paths
            r'\.exe$|\.bat$|\.cmd$',  # Executable files
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                analysis['risk_score'] += 25
                analysis['threat_indicators'].append(f'Suspicious URL pattern: {pattern}')
        
        return analysis
    
    def analyze_email(self, email: str) -> Dict:
        """Analyze an email address for threats."""
        analysis = {}
        
        # Check for suspicious email patterns
        suspicious_patterns = [
            r'[a-z0-9]{20,}@',  # Very long local part
            r'[0-9]{10,}@',  # Many numbers
            r'admin@|root@|test@',  # Common admin emails
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, email, re.IGNORECASE):
                analysis['risk_score'] += 15
                analysis['threat_indicators'].append(f'Suspicious email pattern: {pattern}')
        
        return analysis
    
    def analyze_hash(self, hash_value: str) -> Dict:
        """Analyze a hash for threats."""
        analysis = {}
        
        # Check hash length and format
        if len(hash_value) == 32:
            analysis['hash_type'] = 'MD5'
        elif len(hash_value) == 40:
            analysis['hash_type'] = 'SHA1'
        elif len(hash_value) == 64:
            analysis['hash_type'] = 'SHA256'
        else:
            analysis['hash_type'] = 'Unknown'
        
        # Check against local threat database
        db_analysis = self.check_local_threat_db(hash_value, 'hash')
        if db_analysis:
            analysis.update(db_analysis)
        
        return analysis
    
    def is_private_ip(self, ip: str) -> bool:
        """Check if IP is private."""
        private_ranges = [
            ('10.0.0.0', '10.255.255.255'),
            ('172.16.0.0', '172.31.255.255'),
            ('192.168.0.0', '192.168.255.255'),
            ('127.0.0.0', '127.255.255.255')
        ]
        
        ip_parts = [int(x) for x in ip.split('.')]
        ip_num = ip_parts[0] * 16777216 + ip_parts[1] * 65536 + ip_parts[2] * 256 + ip_parts[3]
        
        for start, end in private_ranges:
            start_parts = [int(x) for x in start.split('.')]
            end_parts = [int(x) for x in end.split('.')]
            start_num = start_parts[0] * 16777216 + start_parts[1] * 65536 + start_parts[2] * 256 + start_parts[3]
            end_num = end_parts[0] * 16777216 + end_parts[1] * 65536 + end_parts[2] * 256 + end_parts[3]
            
            if start_num <= ip_num <= end_num:
                return True
        
        return False
    
    def is_suspicious_ip(self, ip: str) -> bool:
        """Check if IP has suspicious characteristics."""
        # Check for patterns commonly associated with malicious IPs
        suspicious_patterns = [
            r'^1\.1\.1\.',  # Cloudflare DNS
            r'^8\.8\.8\.',  # Google DNS
            r'^0\.0\.0\.',  # Invalid
            r'^255\.255\.255\.',  # Broadcast
        ]
        
        for pattern in suspicious_patterns:
            if re.match(pattern, ip):
                return True
        
        return False
    
    def is_typosquatting(self, domain: str) -> bool:
        """Check if domain might be typosquatting."""
        # This is a simplified check - in a real implementation,
        # you would compare against a list of legitimate domains
        common_typos = [
            'g00gle', 'go0gle', 'g0ogle', 'goog1e',
            'faceb00k', 'faceb0ok', 'facebo0k',
            'amaz0n', 'amaz0n', 'amaz0n',
            'micr0soft', 'micr0s0ft', 'microsoft'
        ]
        
        return domain.lower() in common_typos
    
    def check_local_threat_db(self, ioc: str, ioc_type: str) -> Optional[Dict]:
        """Check IOC against local threat database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT threat_type, confidence_score, first_seen, last_seen, 
                       source, description, tags
                FROM threats 
                WHERE ioc = ? AND ioc_type = ?
            ''', (ioc, ioc_type))
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                return {
                    'threat_type': result[0],
                    'confidence_score': result[1],
                    'first_seen': result[2],
                    'last_seen': result[3],
                    'source': result[4],
                    'description': result[5],
                    'tags': result[6]
                }
            
            return None
            
        except Exception as e:
            self.console.print(f"❌ [red]Database query error: {str(e)}[/red]")
            return None
    
    def fetch_threat_feeds(self) -> Dict:
        """Fetch threat intelligence from various feeds."""
        feed_results = {}
        
        self.console.print("🌐 [cyan]Fetching threat intelligence feeds...[/cyan]")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task("Fetching feeds...", total=len(self.threat_feeds))
            
            for feed_name, feed_url in self.threat_feeds.items():
                progress.update(task, description=f"Fetching {feed_name}...")
                
                try:
                    # Simulate API calls (in real implementation, you would use actual APIs)
                    feed_data = self.simulate_feed_fetch(feed_name)
                    feed_results[feed_name] = feed_data
                    
                    # Update database
                    self.update_feed_status(feed_name, 'success', len(feed_data.get('iocs', [])))
                    
                except Exception as e:
                    self.console.print(f"❌ [red]Error fetching {feed_name}: {str(e)}[/red]")
                    self.update_feed_status(feed_name, 'error', 0)
                
                progress.advance(task)
        
        return feed_results
    
    def simulate_feed_fetch(self, feed_name: str) -> Dict:
        """Simulate fetching data from threat feeds."""
        # This simulates real threat feed data
        sample_data = {
            'abuseipdb': {
                'iocs': [
                    {'ip': '192.168.1.100', 'type': 'ip', 'threat': 'malware', 'confidence': 85},
                    {'ip': '10.0.0.50', 'type': 'ip', 'threat': 'phishing', 'confidence': 90},
                ],
                'total_count': 2,
                'last_updated': datetime.now().isoformat()
            },
            'virustotal': {
                'iocs': [
                    {'hash': 'a' * 64, 'type': 'hash', 'threat': 'malware', 'confidence': 95},
                    {'domain': 'malicious.example.com', 'type': 'domain', 'threat': 'phishing', 'confidence': 88},
                ],
                'total_count': 2,
                'last_updated': datetime.now().isoformat()
            },
            'alienvault': {
                'iocs': [
                    {'url': 'http://suspicious.site.com/payload', 'type': 'url', 'threat': 'malware', 'confidence': 92},
                    {'email': 'spam@malicious.com', 'type': 'email', 'threat': 'spam', 'confidence': 75},
                ],
                'total_count': 2,
                'last_updated': datetime.now().isoformat()
            }
        }
        
        return sample_data.get(feed_name, {'iocs': [], 'total_count': 0, 'last_updated': datetime.now().isoformat()})
    
    def update_feed_status(self, feed_name: str, status: str, record_count: int):
        """Update threat feed status in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO threat_feeds 
                (feed_name, last_update, status, record_count)
                VALUES (?, ?, ?, ?)
            ''', (feed_name, datetime.now().isoformat(), status, record_count))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.console.print(f"❌ [red]Error updating feed status: {str(e)}[/red]")
    
    def analyze_threat_report(self, report_text: str) -> Dict:
        """Analyze a threat report and extract IOCs."""
        self.console.print("📄 [cyan]Analyzing threat report...[/cyan]")
        
        # Extract IOCs
        iocs = self.extract_iocs(report_text)
        
        # Analyze each IOC
        analysis_results = {
            'total_iocs': sum(len(ioc_list) for ioc_list in iocs.values()),
            'ioc_types': iocs,
            'threat_analysis': {},
            'risk_assessment': {
                'high_risk': 0,
                'medium_risk': 0,
                'low_risk': 0
            }
        }
        
        for ioc_type, ioc_list in iocs.items():
            analysis_results['threat_analysis'][ioc_type] = []
            
            for ioc in ioc_list:
                analysis = self.analyze_ioc(ioc, ioc_type)
                analysis_results['threat_analysis'][ioc_type].append(analysis)
                
                # Categorize risk
                if analysis['risk_score'] >= 70:
                    analysis_results['risk_assessment']['high_risk'] += 1
                elif analysis['risk_score'] >= 40:
                    analysis_results['risk_assessment']['medium_risk'] += 1
                else:
                    analysis_results['risk_assessment']['low_risk'] += 1
        
        return analysis_results
    
    def display_threat_analysis(self, analysis: Dict):
        """Display threat analysis results."""
        self.console.print(f"\n📊 [bold green]Threat Intelligence Analysis[/bold green]")
        
        # Summary
        self.console.print(f"🔍 [cyan]Total IOCs Found:[/cyan] {analysis['total_iocs']}")
        
        # IOC breakdown
        for ioc_type, ioc_list in analysis['ioc_types'].items():
            if ioc_list:
                self.console.print(f"  {ioc_type.upper()}: {len(ioc_list)}")
        
        # Risk assessment
        risk = analysis['risk_assessment']
        self.console.print(f"\n⚠️ [bold yellow]Risk Assessment:[/bold yellow]")
        self.console.print(f"  High Risk: {risk['high_risk']}")
        self.console.print(f"  Medium Risk: {risk['medium_risk']}")
        self.console.print(f"  Low Risk: {risk['low_risk']}")
        
        # Detailed analysis
        for ioc_type, analyses in analysis['threat_analysis'].items():
            if analyses:
                self.console.print(f"\n🔍 [bold cyan]{ioc_type.upper()} Analysis:[/bold cyan]")
                
                table = Table(title=f"{ioc_type.upper()} Indicators")
                table.add_column("IOC", style="cyan")
                table.add_column("Risk Score", style="yellow")
                table.add_column("Threat Indicators", style="red")
                table.add_column("Reputation", style="green")
                
                for analysis_item in analyses:
                    indicators = ', '.join(analysis_item.get('threat_indicators', []))
                    if not indicators:
                        indicators = "None"
                    
                    table.add_row(
                        analysis_item['ioc'],
                        str(analysis_item.get('risk_score', 0)),
                        indicators,
                        analysis_item.get('reputation', 'Unknown')
                    )
                
                self.console.print(table)
    
    def generate_threat_report(self, analysis: Dict, output_file: str = None) -> str:
        """Generate a comprehensive threat intelligence report."""
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"threat_report_{timestamp}.json"
        
        report_path = Path("reports") / output_file
        report_path.parent.mkdir(exist_ok=True)
        
        report_data = {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'total_iocs': analysis['total_iocs'],
                'analysis_duration': 'N/A'
            },
            'risk_assessment': analysis['risk_assessment'],
            'detailed_analysis': analysis['threat_analysis'],
            'recommendations': self.generate_recommendations(analysis)
        }
        
        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        self.console.print(f"📄 [green]Threat report saved to: {report_path}[/green]")
        return str(report_path)
    
    def generate_recommendations(self, analysis: Dict) -> List[str]:
        """Generate security recommendations based on threat analysis."""
        recommendations = []
        
        risk_assessment = analysis['risk_assessment']
        
        if risk_assessment['high_risk'] > 0:
            recommendations.append("Immediately block high-risk IOCs")
            recommendations.append("Conduct incident response investigation")
            recommendations.append("Update security controls and monitoring")
        
        if risk_assessment['medium_risk'] > 0:
            recommendations.append("Monitor medium-risk IOCs closely")
            recommendations.append("Implement additional security measures")
        
        if analysis['total_iocs'] > 10:
            recommendations.append("Consider implementing automated IOC blocking")
            recommendations.append("Enhance threat intelligence sharing")
        
        return recommendations
    
    def run(self, report_text: str = None) -> Dict:
        """Main method to run the threat intelligence platform."""
        self.console.print(f"\n🌐 [bold blue]Starting Threat Intelligence Platform[/bold blue]")
        
        # Fetch threat feeds
        feed_results = self.fetch_threat_feeds()
        
        # Analyze threat report if provided
        if report_text:
            analysis = self.analyze_threat_report(report_text)
            self.display_threat_analysis(analysis)
            
            # Generate report
            report_path = self.generate_threat_report(analysis)
            
            return {
                'feed_results': feed_results,
                'analysis': analysis,
                'report_path': report_path
            }
        else:
            # Demo analysis
            demo_text = """
            Recent security incident involving IP 192.168.1.100 and domain malicious.example.com.
            Suspicious URL http://suspicious.site.com/payload detected in network traffic.
            Email spam@malicious.com identified as part of phishing campaign.
            """
            
            analysis = self.analyze_threat_report(demo_text)
            self.display_threat_analysis(analysis)
            
            return {
                'feed_results': feed_results,
                'analysis': analysis
            }
    
    def run_demo(self) -> Dict:
        """Run a demonstration of threat intelligence capabilities."""
        self.console.print("\n🎯 [bold yellow]Threat Intelligence Demo Mode[/bold yellow]")
        
        demo_text = """
        Security Alert: Multiple indicators of compromise detected.
        
        IP Addresses: 192.168.1.100, 10.0.0.50
        Domains: malicious.example.com, phishing.site.net
        URLs: http://suspicious.site.com/payload, https://fake.login.com
        Emails: spam@malicious.com, admin@fake.com
        Hashes: a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456
        """
        
        return self.analyze_threat_report(demo_text)
    
    def generate_report(self) -> Dict:
        """Generate a comprehensive threat intelligence report."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Get statistics
            cursor.execute('SELECT COUNT(*) FROM threats')
            total_threats = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM threat_feeds')
            total_feeds = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM ioc_analysis')
            total_analyses = cursor.fetchone()[0]
            
            conn.close()
            
            return {
                'module': 'Threat Intelligence Platform',
                'capabilities': [
                    'IOC extraction and analysis',
                    'Real-time threat feed aggregation',
                    'Risk assessment and scoring',
                    'Threat report generation',
                    'Local threat database management'
                ],
                'statistics': {
                    'total_threats_stored': total_threats,
                    'threat_feeds_monitored': total_feeds,
                    'ioc_analyses_performed': total_analyses
                },
                'supported_ioc_types': list(self.ioc_types.keys()),
                'threat_categories': list(self.threat_categories.keys())
            }
            
        except Exception as e:
            return {
                'module': 'Threat Intelligence Platform',
                'error': str(e)
            }
