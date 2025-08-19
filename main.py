#!/usr/bin/env python3
"""
Cybersecurity Portfolio - Main Application
A comprehensive cybersecurity toolkit showcasing various security skills and tools.
"""

import os
import sys
import argparse
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
import time

# Add project root to path
project_root = Path(__file__).parent
sys.path.append(str(project_root))

from network_scanner.scanner import NetworkScanner
from password_toolkit.password_analyzer import PasswordAnalyzer
from threat_intelligence.threat_feed import ThreatIntelligence
from security_automation.automation import SecurityAutomation
from incident_response.forensics import IncidentResponse
from web_security.web_scanner import WebSecurityScanner
from cryptography_tools.crypto_utils import CryptoTools
from malware_analysis.malware_detector import MalwareDetector
from compliance_tools.compliance_checker import ComplianceChecker

console = Console()

class CybersecurityPortfolio:
    """Main class for the Cybersecurity Portfolio application."""
    
    def __init__(self):
        self.console = Console()
        self.modules = {
            'network': NetworkScanner(),
            'password': PasswordAnalyzer(),
            'threat': ThreatIntelligence(),
            'automation': SecurityAutomation(),
            'incident': IncidentResponse(),
            'web': WebSecurityScanner(),
            'crypto': CryptoTools(),
            'malware': MalwareDetector(),
            'compliance': ComplianceChecker()
        }
    
    def display_banner(self):
        """Display the application banner."""
        banner = """
        ╔══════════════════════════════════════════════════════════════╗
        ║                    🔒 CYBERSECURITY PORTFOLIO 🔒              ║
        ║                                                              ║
        ║  A comprehensive security toolkit showcasing cybersecurity   ║
        ║  skills, tools, and methodologies for professional growth   ║
        ╚══════════════════════════════════════════════════════════════╝
        """
        self.console.print(Panel(banner, style="bold blue"))
    
    def show_menu(self):
        """Display the main menu."""
        table = Table(title="🔧 Available Security Tools", show_header=True, header_style="bold magenta")
        table.add_column("Option", style="cyan", no_wrap=True)
        table.add_column("Module", style="green")
        table.add_column("Description", style="white")
        
        options = [
            ("1", "Network Scanner", "Advanced network security scanning and analysis"),
            ("2", "Password Toolkit", "Password strength analysis and security tools"),
            ("3", "Threat Intelligence", "Real-time threat data collection and analysis"),
            ("4", "Security Automation", "Automated security testing and monitoring"),
            ("5", "Incident Response", "Digital forensics and incident handling tools"),
            ("6", "Web Security", "Web application security testing and analysis"),
            ("7", "Cryptography Tools", "Encryption, decryption, and crypto utilities"),
            ("8", "Malware Analysis", "Malware detection and analysis tools"),
            ("9", "Compliance Tools", "Security compliance checking and reporting"),
            ("0", "Exit", "Exit the application")
        ]
        
        for option, module, description in options:
            table.add_row(option, module, description)
        
        self.console.print(table)
    
    def run_module(self, module_name):
        """Run a specific security module."""
        try:
            if module_name in self.modules:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=self.console
                ) as progress:
                    task = progress.add_task(f"Initializing {module_name} module...", total=None)
                    time.sleep(1)  # Simulate initialization
                    progress.update(task, description=f"Running {module_name} module...")
                    
                    # Run the module
                    result = self.modules[module_name].run()
                    
                    progress.update(task, description=f"Completed {module_name} module")
                    time.sleep(0.5)
                
                self.console.print(f"\n✅ [green]Successfully executed {module_name} module[/green]")
                return result
            else:
                self.console.print(f"❌ [red]Module '{module_name}' not found[/red]")
                return None
        except Exception as e:
            self.console.print(f"❌ [red]Error running {module_name} module: {str(e)}[/red]")
            return None
    
    def run_demo(self):
        """Run a demonstration of all modules."""
        self.console.print("\n🎯 [bold yellow]Running Full Portfolio Demonstration[/bold yellow]")
        
        demo_results = {}
        for name, module in self.modules.items():
            self.console.print(f"\n🔧 [cyan]Demonstrating {name} module...[/cyan]")
            try:
                result = module.run_demo()
                demo_results[name] = result
                self.console.print(f"✅ [green]{name} demo completed successfully[/green]")
            except Exception as e:
                self.console.print(f"❌ [red]{name} demo failed: {str(e)}[/red]")
                demo_results[name] = None
        
        return demo_results
    
    def generate_report(self):
        """Generate a comprehensive security report."""
        self.console.print("\n📊 [bold yellow]Generating Security Portfolio Report[/bold yellow]")
        
        report = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'modules': {},
            'overall_score': 0,
            'recommendations': []
        }
        
        for name, module in self.modules.items():
            try:
                module_report = module.generate_report()
                report['modules'][name] = module_report
            except Exception as e:
                report['modules'][name] = {'error': str(e)}
        
        # Calculate overall score
        successful_modules = len([m for m in report['modules'].values() if 'error' not in m])
        report['overall_score'] = (successful_modules / len(self.modules)) * 100
        
        return report
    
    def interactive_mode(self):
        """Run the application in interactive mode."""
        while True:
            self.show_menu()
            choice = input("\n🎯 Select an option (0-9): ").strip()
            
            if choice == '0':
                self.console.print("\n👋 [yellow]Thank you for using Cybersecurity Portfolio![/yellow]")
                break
            elif choice == '1':
                self.run_module('network')
            elif choice == '2':
                self.run_module('password')
            elif choice == '3':
                self.run_module('threat')
            elif choice == '4':
                self.run_module('automation')
            elif choice == '5':
                self.run_module('incident')
            elif choice == '6':
                self.run_module('web')
            elif choice == '7':
                self.run_module('crypto')
            elif choice == '8':
                self.run_module('malware')
            elif choice == '9':
                self.run_module('compliance')
            else:
                self.console.print("❌ [red]Invalid option. Please try again.[/red]")
            
            input("\nPress Enter to continue...")

def main():
    """Main entry point for the application."""
    parser = argparse.ArgumentParser(description='Cybersecurity Portfolio - Security Toolkit')
    parser.add_argument('--demo', action='store_true', help='Run demonstration mode')
    parser.add_argument('--report', action='store_true', help='Generate security report')
    parser.add_argument('--module', type=str, help='Run specific module')
    parser.add_argument('--interactive', action='store_true', help='Run in interactive mode')
    
    args = parser.parse_args()
    
    portfolio = CybersecurityPortfolio()
    portfolio.display_banner()
    
    if args.demo:
        portfolio.run_demo()
    elif args.report:
        report = portfolio.generate_report()
        portfolio.console.print(f"\n📊 [bold green]Overall Portfolio Score: {report['overall_score']:.1f}%[/bold green]")
    elif args.module:
        portfolio.run_module(args.module)
    else:
        portfolio.interactive_mode()

if __name__ == "__main__":
    main()
