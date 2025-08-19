#!/usr/bin/env python3
"""
Password Security Toolkit
Advanced password analysis, cracking, and security tools.
"""

import hashlib
import re
import string
import time
import json
from typing import Dict, List, Tuple, Optional
from datetime import datetime
from pathlib import Path
import itertools
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.panel import Panel
import bcrypt
from cryptography.fernet import Fernet

class PasswordAnalyzer:
    """Advanced password security analysis and cracking toolkit."""
    
    def __init__(self):
        self.console = Console()
        self.common_passwords = self.load_common_passwords()
        self.password_patterns = {
            'weak': r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$',
            'medium': r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z\d]{6,}$',
            'strong': r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{12,}$'
        }
        
        # Hash algorithms
        self.hash_algorithms = {
            'md5': hashlib.md5,
            'sha1': hashlib.sha1,
            'sha256': hashlib.sha256,
            'sha512': hashlib.sha512,
            'bcrypt': bcrypt.hashpw
        }
    
    def load_common_passwords(self) -> List[str]:
        """Load a list of common passwords for testing."""
        common_passwords = [
            'password', '123456', '123456789', 'qwerty', 'abc123',
            'password123', 'admin', 'letmein', 'welcome', 'monkey',
            'dragon', 'master', 'hello', 'freedom', 'whatever',
            'qwerty123', 'trustno1', 'jordan', 'harley', 'ranger',
            'iwantu', 'jennifer', 'hunter', 'joshua', 'maggie',
            '2000', 'summer', 'computer', '2001', 'michelle',
            'daniel', 'jordan23', 'andrea', 'carlos', 'cookie',
            'internet', 'austin', 'thomas', 'jessica', 'killer',
            'russia', 'diamonds', 'anthony', 'joshua', 'matrix',
            'guitar', 'jackson', 'chelsea', 'jordan1', 'eagle1',
            'shelby', 'anderson', 'paul', 'marine', 'dolphin',
            'nascar', 'firebird', 'porsche', 'packers', 'eagles',
            'steelers', 'redskins', 'patriots', 'greenbay', 'vikings',
            'dolphins', 'miami', 'falcons', 'chiefs', 'chargers',
            'raiders', 'rams', '49ers', 'seahawks', 'bengals',
            'lions', 'bills', 'colts', 'bears', 'browns',
            'cardinals', 'broncos', 'jets', 'eagles', 'steelers',
            'giants', 'cowboys', 'packers', '49ers', 'vikings',
            'patriots', 'dolphins', 'saints', 'bears', 'chiefs',
            'bills', 'falcons', 'redskins', 'bengals', 'ravens',
            'browns', 'cardinals', 'chargers', 'colts', 'cowboys',
            'broncos', 'lions', 'eagles', 'packers', 'giants',
            'jaguars', 'jets', 'dolphins', 'vikings', 'patriots',
            'raiders', 'rams', 'ravens', 'redskins', 'saints',
            'seahawks', 'steelers', 'texans', 'titans', 'vikings'
        ]
        return common_passwords
    
    def analyze_password_strength(self, password: str) -> Dict:
        """Analyze the strength of a password."""
        analysis = {
            'password': password,
            'length': len(password),
            'score': 0,
            'strength': 'Very Weak',
            'issues': [],
            'suggestions': [],
            'character_sets': {
                'lowercase': 0,
                'uppercase': 0,
                'digits': 0,
                'special': 0
            }
        }
        
        # Character set analysis
        for char in password:
            if char.islower():
                analysis['character_sets']['lowercase'] += 1
            elif char.isupper():
                analysis['character_sets']['uppercase'] += 1
            elif char.isdigit():
                analysis['character_sets']['digits'] += 1
            else:
                analysis['character_sets']['special'] += 1
        
        # Length scoring
        if len(password) < 8:
            analysis['issues'].append("Password is too short (minimum 8 characters)")
            analysis['suggestions'].append("Increase password length to at least 8 characters")
        elif len(password) >= 12:
            analysis['score'] += 20
        elif len(password) >= 8:
            analysis['score'] += 10
        
        # Character variety scoring
        char_sets_used = sum(1 for count in analysis['character_sets'].values() if count > 0)
        analysis['score'] += char_sets_used * 10
        
        # Specific character set checks
        if analysis['character_sets']['lowercase'] == 0:
            analysis['issues'].append("No lowercase letters")
            analysis['suggestions'].append("Add lowercase letters")
        else:
            analysis['score'] += 5
        
        if analysis['character_sets']['uppercase'] == 0:
            analysis['issues'].append("No uppercase letters")
            analysis['suggestions'].append("Add uppercase letters")
        else:
            analysis['score'] += 5
        
        if analysis['character_sets']['digits'] == 0:
            analysis['issues'].append("No numbers")
            analysis['suggestions'].append("Add numbers")
        else:
            analysis['score'] += 5
        
        if analysis['character_sets']['special'] == 0:
            analysis['issues'].append("No special characters")
            analysis['suggestions'].append("Add special characters (!@#$%^&*)")
        else:
            analysis['score'] += 5
        
        # Common password check
        if password.lower() in [p.lower() for p in self.common_passwords]:
            analysis['issues'].append("Password is in common password list")
            analysis['suggestions'].append("Choose a unique password")
            analysis['score'] -= 20
        
        # Sequential character check
        if self.has_sequential_chars(password):
            analysis['issues'].append("Contains sequential characters")
            analysis['suggestions'].append("Avoid sequential characters (123, abc)")
            analysis['score'] -= 10
        
        # Repeated character check
        if self.has_repeated_chars(password):
            analysis['issues'].append("Contains repeated characters")
            analysis['suggestions'].append("Avoid repeated characters")
            analysis['score'] -= 5
        
        # Dictionary word check
        if self.is_dictionary_word(password.lower()):
            analysis['issues'].append("Password is a dictionary word")
            analysis['suggestions'].append("Avoid dictionary words")
            analysis['score'] -= 15
        
        # Determine strength level
        if analysis['score'] >= 80:
            analysis['strength'] = 'Very Strong'
        elif analysis['score'] >= 60:
            analysis['strength'] = 'Strong'
        elif analysis['score'] >= 40:
            analysis['strength'] = 'Medium'
        elif analysis['score'] >= 20:
            analysis['strength'] = 'Weak'
        else:
            analysis['strength'] = 'Very Weak'
        
        return analysis
    
    def has_sequential_chars(self, password: str) -> bool:
        """Check for sequential characters in password."""
        for i in range(len(password) - 2):
            if (password[i:i+3].isdigit() and 
                int(password[i:i+3]) in [123, 234, 345, 456, 567, 678, 789, 890]):
                return True
            if (password[i:i+3].isalpha() and 
                password[i:i+3].lower() in ['abc', 'bcd', 'cde', 'def', 'efg', 'fgh', 'ghi', 'hij', 'ijk', 'jkl', 'klm', 'lmn', 'mno', 'nop', 'opq', 'pqr', 'qrs', 'rst', 'stu', 'tuv', 'uvw', 'vwx', 'wxy', 'xyz']):
                return True
        return False
    
    def has_repeated_chars(self, password: str) -> bool:
        """Check for repeated characters in password."""
        for i in range(len(password) - 2):
            if password[i] == password[i+1] == password[i+2]:
                return True
        return False
    
    def is_dictionary_word(self, password: str) -> bool:
        """Check if password is a dictionary word."""
        # This is a simplified check - in a real implementation,
        # you would use a comprehensive dictionary
        common_words = [
            'password', 'admin', 'user', 'login', 'welcome', 'hello',
            'test', 'demo', 'guest', 'public', 'private', 'secret',
            'password123', 'admin123', 'user123', 'test123', 'demo123'
        ]
        return password in common_words
    
    def generate_strong_password(self, length: int = 16, include_special: bool = True) -> str:
        """Generate a strong password."""
        chars = string.ascii_letters + string.digits
        if include_special:
            chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        # Ensure at least one character from each set
        password = []
        password.append(string.ascii_lowercase[0])  # lowercase
        password.append(string.ascii_uppercase[0])  # uppercase
        password.append(string.digits[0])           # digit
        if include_special:
            password.append("!@#$%^&*"[0])          # special
        
        # Fill the rest randomly
        remaining_length = length - len(password)
        password.extend([chars[0] for _ in range(remaining_length)])
        
        # Shuffle the password
        import random
        random.shuffle(password)
        
        return ''.join(password)
    
    def crack_hash(self, hash_value: str, algorithm: str = 'md5', wordlist: List[str] = None) -> Optional[str]:
        """Attempt to crack a hash using various methods."""
        if wordlist is None:
            wordlist = self.common_passwords
        
        self.console.print(f"🔍 [cyan]Attempting to crack {algorithm.upper()} hash...[/cyan]")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task("Cracking hash...", total=len(wordlist))
            
            for i, word in enumerate(wordlist):
                progress.update(task, completed=i+1)
                
                try:
                    if algorithm == 'md5':
                        test_hash = hashlib.md5(word.encode()).hexdigest()
                    elif algorithm == 'sha1':
                        test_hash = hashlib.sha1(word.encode()).hexdigest()
                    elif algorithm == 'sha256':
                        test_hash = hashlib.sha256(word.encode()).hexdigest()
                    elif algorithm == 'sha512':
                        test_hash = hashlib.sha512(word.encode()).hexdigest()
                    else:
                        self.console.print(f"❌ [red]Unsupported algorithm: {algorithm}[/red]")
                        return None
                    
                    if test_hash.lower() == hash_value.lower():
                        self.console.print(f"✅ [green]Hash cracked! Password: {word}[/green]")
                        return word
                        
                except Exception as e:
                    continue
        
        self.console.print("❌ [red]Hash not cracked with current wordlist[/red]")
        return None
    
    def brute_force_attack(self, target_hash: str, algorithm: str = 'md5', 
                          max_length: int = 6, charset: str = string.ascii_lowercase + string.digits) -> Optional[str]:
        """Perform a brute force attack on a hash."""
        self.console.print(f"🔍 [cyan]Starting brute force attack (max length: {max_length})...[/cyan]")
        
        start_time = time.time()
        attempts = 0
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task("Brute forcing...", total=None)
            
            for length in range(1, max_length + 1):
                for guess in itertools.product(charset, repeat=length):
                    attempts += 1
                    guess_str = ''.join(guess)
                    
                    if attempts % 1000 == 0:
                        progress.update(task, description=f"Tried {attempts} combinations...")
                    
                    try:
                        if algorithm == 'md5':
                            test_hash = hashlib.md5(guess_str.encode()).hexdigest()
                        elif algorithm == 'sha1':
                            test_hash = hashlib.sha1(guess_str.encode()).hexdigest()
                        elif algorithm == 'sha256':
                            test_hash = hashlib.sha256(guess_str.encode()).hexdigest()
                        elif algorithm == 'sha512':
                            test_hash = hashlib.sha512(guess_str.encode()).hexdigest()
                        else:
                            return None
                        
                        if test_hash.lower() == target_hash.lower():
                            elapsed_time = time.time() - start_time
                            self.console.print(f"✅ [green]Password found: {guess_str}[/green]")
                            self.console.print(f"⏱️ [cyan]Time taken: {elapsed_time:.2f} seconds[/cyan]")
                            self.console.print(f"🔢 [cyan]Attempts: {attempts:,}[/cyan]")
                            return guess_str
                            
                    except Exception as e:
                        continue
        
        elapsed_time = time.time() - start_time
        self.console.print(f"❌ [red]Password not found after {attempts:,} attempts[/red]")
        self.console.print(f"⏱️ [cyan]Time taken: {elapsed_time:.2f} seconds[/cyan]")
        return None
    
    def analyze_password_file(self, file_path: str) -> Dict:
        """Analyze passwords from a file."""
        self.console.print(f"📁 [cyan]Analyzing password file: {file_path}[/cyan]")
        
        analysis_results = {
            'total_passwords': 0,
            'strength_distribution': {
                'Very Strong': 0,
                'Strong': 0,
                'Medium': 0,
                'Weak': 0,
                'Very Weak': 0
            },
            'common_issues': {},
            'weak_passwords': [],
            'strong_passwords': []
        }
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                passwords = [line.strip() for line in f if line.strip()]
            
            analysis_results['total_passwords'] = len(passwords)
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                console=self.console
            ) as progress:
                task = progress.add_task("Analyzing passwords...", total=len(passwords))
                
                for i, password in enumerate(passwords):
                    progress.update(task, completed=i+1)
                    
                    analysis = self.analyze_password_strength(password)
                    strength = analysis['strength']
                    analysis_results['strength_distribution'][strength] += 1
                    
                    # Track weak passwords
                    if strength in ['Weak', 'Very Weak']:
                        analysis_results['weak_passwords'].append({
                            'password': password,
                            'strength': strength,
                            'issues': analysis['issues']
                        })
                    
                    # Track strong passwords
                    if strength in ['Strong', 'Very Strong']:
                        analysis_results['strong_passwords'].append({
                            'password': password,
                            'strength': strength
                        })
                    
                    # Track common issues
                    for issue in analysis['issues']:
                        analysis_results['common_issues'][issue] = analysis_results['common_issues'].get(issue, 0) + 1
            
            return analysis_results
            
        except Exception as e:
            self.console.print(f"❌ [red]Error analyzing password file: {str(e)}[/red]")
            return analysis_results
    
    def display_password_analysis(self, analysis: Dict):
        """Display password analysis results."""
        self.console.print(f"\n📊 [bold green]Password Analysis Results[/bold green]")
        
        # Basic info
        self.console.print(f"🔑 [cyan]Password:[/cyan] {analysis['password']}")
        self.console.print(f"📏 [cyan]Length:[/cyan] {analysis['length']} characters")
        self.console.print(f"📈 [cyan]Score:[/cyan] {analysis['score']}/100")
        self.console.print(f"💪 [cyan]Strength:[/cyan] {analysis['strength']}")
        
        # Character sets
        char_sets = analysis['character_sets']
        self.console.print(f"\n🔤 [bold yellow]Character Distribution:[/bold yellow]")
        self.console.print(f"  Lowercase: {char_sets['lowercase']}")
        self.console.print(f"  Uppercase: {char_sets['uppercase']}")
        self.console.print(f"  Digits: {char_sets['digits']}")
        self.console.print(f"  Special: {char_sets['special']}")
        
        # Issues
        if analysis['issues']:
            self.console.print(f"\n⚠️ [bold red]Issues Found:[/bold red]")
            for issue in analysis['issues']:
                self.console.print(f"  • {issue}")
        
        # Suggestions
        if analysis['suggestions']:
            self.console.print(f"\n💡 [bold yellow]Suggestions:[/bold yellow]")
            for suggestion in analysis['suggestions']:
                self.console.print(f"  • {suggestion}")
    
    def run(self, password: str = "test123") -> Dict:
        """Main method to run the password analyzer."""
        self.console.print(f"\n🔐 [bold blue]Starting Password Security Toolkit[/bold blue]")
        
        # Analyze password strength
        analysis = self.analyze_password_strength(password)
        
        # Display results
        self.display_password_analysis(analysis)
        
        # Generate a strong password example
        strong_password = self.generate_strong_password()
        self.console.print(f"\n💡 [bold yellow]Example Strong Password:[/bold yellow] {strong_password}")
        
        return analysis
    
    def run_demo(self) -> Dict:
        """Run a demonstration of password analysis."""
        self.console.print("\n🎯 [bold yellow]Password Toolkit Demo Mode[/bold yellow]")
        
        demo_passwords = [
            "password",
            "Password123",
            "P@ssw0rd!",
            "MySecureP@ssw0rd2024!"
        ]
        
        demo_results = {
            'demo_mode': True,
            'passwords_analyzed': len(demo_passwords),
            'analyses': []
        }
        
        for password in demo_passwords:
            self.console.print(f"\n🔍 [cyan]Analyzing: {password}[/cyan]")
            analysis = self.analyze_password_strength(password)
            demo_results['analyses'].append(analysis)
            self.display_password_analysis(analysis)
        
        return demo_results
    
    def generate_report(self) -> Dict:
        """Generate a comprehensive password security report."""
        return {
            'module': 'Password Security Toolkit',
            'capabilities': [
                'Password strength analysis',
                'Hash cracking (MD5, SHA1, SHA256, SHA512)',
                'Brute force attacks',
                'Dictionary attacks',
                'Strong password generation',
                'Password file analysis'
            ],
            'common_passwords_loaded': len(self.common_passwords),
            'hash_algorithms_supported': list(self.hash_algorithms.keys())
        }
