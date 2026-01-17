"""
OSINT Reconnaissance Framework
Main entry point and CLI interface
"""

import argparse
import sys
import yaml
from pathlib import Path
from typing import Dict, Any
import os
from dotenv import load_dotenv

from utils.logger import setup_logger, get_logger
from modules.whois_recon import WhoisRecon
from modules.dns_recon import DNSRecon
from modules.social_intel import SocialIntel
from modules.breach_checker import BreachChecker
from modules.search_recon import SearchRecon
from modules.profiler import Profiler
from modules.visualizer import Visualizer
from modules.reporter import Reporter

# Load environment variables
load_dotenv()

logger = None


class OSINTFramework:
    """Main OSINT Framework orchestrator"""
    
    def __init__(self, config_file: str = "config.yaml"):
        self.config = self._load_config(config_file)
        self._setup_logging()
        self._initialize_modules()
    
    def _load_config(self, config_file: str) -> Dict[str, Any]:
        """Load configuration from YAML file"""
        try:
            with open(config_file, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"Warning: Could not load config file: {e}")
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            'modules': {
                'whois': {'enabled': True},
                'dns': {'enabled': True},
                'social_intel': {'enabled': True},
                'breach_checker': {'enabled': True},
                'search_recon': {'enabled': True},
            },
            'output': {
                'directory': 'reports',
                'formats': ['html', 'json']
            },
            'logging': {
                'level': 'INFO',
                'file': 'logs/osint.log',
                'console': True
            }
        }
    
    def _setup_logging(self):
        """Setup logging"""
        global logger
        
        log_config = self.config.get('logging', {})
        log_level = log_config.get('level', 'INFO')
        log_file = log_config.get('file', 'logs/osint.log')
        console = log_config.get('console', True)
        
        # Create logs directory
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        
        # Map string level to logging constant
        level_map = {
            'DEBUG': 10,
            'INFO': 20,
            'WARNING': 30,
            'ERROR': 40
        }
        
        logger = setup_logger(
            log_file=log_file,
            level=level_map.get(log_level, 20),
            console=console
        )
    
    def _initialize_modules(self):
        """Initialize reconnaissance modules"""
        # Get API keys from environment or config
        api_keys = self.config.get('api_keys', {})
        
        hibp_key = os.getenv('HIBP_API_KEY') or api_keys.get('haveibeenpwned', '')
        shodan_key = os.getenv('SHODAN_API_KEY') or api_keys.get('shodan', '')
        github_token = os.getenv('GITHUB_TOKEN') or api_keys.get('github', '')
        google_key = os.getenv('GOOGLE_API_KEY') or api_keys.get('google_custom_search', {}).get('api_key', '')
        google_cse = os.getenv('GOOGLE_SEARCH_ENGINE_ID') or api_keys.get('google_custom_search', {}).get('search_engine_id', '')
        
        # Initialize modules
        self.whois = WhoisRecon()
        self.dns = DNSRecon()
        self.social = SocialIntel(github_token=github_token)
        self.breach = BreachChecker(api_key=hibp_key)
        self.search = SearchRecon(
            shodan_api_key=shodan_key,
            google_api_key=google_key,
            google_cse_id=google_cse
        )
        self.profiler = Profiler()
        
        output_dir = self.config.get('output', {}).get('directory', 'reports')
        self.visualizer = Visualizer(output_dir=output_dir)
        self.reporter = Reporter(output_dir=output_dir)
    
    def run_reconnaissance(self, target: str, modules: list = None) -> Dict[str, Any]:
        """
        Run reconnaissance on target
        
        Args:
            target: Target domain or organization
            modules: List of modules to run (None = all enabled)
            
        Returns:
            Dictionary containing all reconnaissance results
        """
        logger.info(f"Starting reconnaissance on target: {target}")
        
        results = {}
        
        # Determine which modules to run
        if modules is None:
            modules = ['whois', 'dns', 'social', 'breach', 'search']
        
        # WHOIS reconnaissance
        if 'whois' in modules and self.config['modules']['whois']['enabled']:
            logger.info("Running WHOIS reconnaissance...")
            results['whois'] = self.whois.query_domain(target)
        
        # DNS reconnaissance
        if 'dns' in modules and self.config['modules']['dns']['enabled']:
            logger.info("Running DNS reconnaissance...")
            dns_results = self.dns.query_all_records(target)
            
            # Subdomain enumeration
            logger.info("Enumerating subdomains...")
            wordlist = self.config.get('modules', {}).get('dns', {}).get('subdomain_wordlist')
            max_subs = self.config.get('modules', {}).get('dns', {}).get('max_subdomains', 100)
            dns_results['subdomains'] = self.dns.enumerate_subdomains(
                target, 
                wordlist_path=wordlist,
                max_subdomains=max_subs
            )
            
            results['dns'] = dns_results
        
        # Social intelligence
        if 'social' in modules and self.config['modules']['social_intel']['enabled']:
            logger.info("Gathering social intelligence...")
            results['social'] = self.social.aggregate_social_intelligence(target)
        
        # Breach checking
        if 'breach' in modules and self.config['modules']['breach_checker']['enabled']:
            logger.info("Checking for data breaches...")
            
            # Collect emails from previous results
            emails = []
            if 'social' in results:
                for email_data in results['social'].get('emails', []):
                    if email_data.get('email'):
                        emails.append(email_data['email'])
            
            if emails:
                breach_results = self.breach.check_multiple_emails(emails)
                results['breaches'] = breach_results
            else:
                logger.warning("No emails found to check for breaches")
        
        # Search reconnaissance
        if 'search' in modules and self.config['modules']['search_recon']['enabled']:
            logger.info("Running search reconnaissance...")
            search_results = {}
            
            # Wayback Machine
            logger.info("Querying Wayback Machine...")
            search_results['wayback'] = self.search.wayback_machine_search(
                f"http://{target}", limit=10
            )
            
            # Certificate Transparency
            logger.info("Searching Certificate Transparency logs...")
            ct_results = self.search.certificate_transparency_search(target)
            search_results['certificates'] = ct_results.get('certificates', [])
            search_results['ct_subdomains'] = ct_results.get('subdomains', [])
            
            # Shodan (if API key available)
            if self.search.shodan:
                logger.info("Searching Shodan...")
                search_results['shodan'] = self.search.shodan_search(target, max_results=10)
            
            results['search'] = search_results
        
        logger.info("Reconnaissance complete!")
        return results
    
    def generate_report(self, target: str, recon_data: Dict[str, Any], 
                       output_name: str = None) -> Dict[str, str]:
        """
        Generate comprehensive report
        
        Args:
            target: Target identifier
            recon_data: Reconnaissance data
            output_name: Base name for output files
            
        Returns:
            Dictionary of generated file paths
        """
        logger.info("Generating target profile...")
        profile = self.profiler.create_profile(target, recon_data)
        
        logger.info("Creating visualizations...")
        visualizations = {}
        
        if output_name:
            visualizations['risk_dashboard'] = self.visualizer.create_risk_dashboard(
                profile, f"{output_name}_risk_dashboard.png"
            )
            visualizations['relationship_graph'] = self.visualizer.create_relationship_graph(
                profile, f"{output_name}_relationships.png"
            )
            if profile.get('timeline'):
                visualizations['timeline'] = self.visualizer.create_timeline_chart(
                    profile, f"{output_name}_timeline.png"
                )
        else:
            visualizations['risk_dashboard'] = self.visualizer.create_risk_dashboard(profile)
            visualizations['relationship_graph'] = self.visualizer.create_relationship_graph(profile)
            if profile.get('timeline'):
                visualizations['timeline'] = self.visualizer.create_timeline_chart(profile)
        
        logger.info("Generating reports...")
        output_formats = self.config.get('output', {}).get('formats', ['html', 'json'])
        reports = {}
        
        if 'html' in output_formats:
            html_file = f"{output_name}.html" if output_name else None
            reports['html'] = self.reporter.generate_html_report(
                profile, visualizations, html_file
            )
        
        if 'json' in output_formats:
            json_file = f"{output_name}.json" if output_name else None
            reports['json'] = self.reporter.generate_json_report(profile, json_file)
        
        if 'csv' in output_formats:
            csv_file = f"{output_name}.csv" if output_name else None
            reports['csv'] = self.reporter.generate_csv_report(profile, csv_file)
        
        return reports


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description='OSINT Reconnaissance Framework - Automated intelligence gathering',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full reconnaissance on a domain
  python osint_framework.py --target example.com --all-modules
  
  # WHOIS and DNS only
  python osint_framework.py --target example.com --modules whois dns
  
  # Custom output name
  python osint_framework.py --target example.com --output my_report
  
  # Specify config file
  python osint_framework.py --target example.com --config custom_config.yaml
        """
    )
    
    parser.add_argument(
        '--target', '-t',
        required=True,
        help='Target domain or organization'
    )
    
    parser.add_argument(
        '--modules', '-m',
        nargs='+',
        choices=['whois', 'dns', 'social', 'breach', 'search'],
        help='Specific modules to run (default: all enabled)'
    )
    
    parser.add_argument(
        '--all-modules', '-a',
        action='store_true',
        help='Run all available modules'
    )
    
    parser.add_argument(
        '--output', '-o',
        help='Output file base name (without extension)'
    )
    
    parser.add_argument(
        '--config', '-c',
        default='config.yaml',
        help='Configuration file path (default: config.yaml)'
    )
    
    parser.add_argument(
        '--no-report',
        action='store_true',
        help='Skip report generation (only run reconnaissance)'
    )
    
    args = parser.parse_args()
    
    try:
        # Initialize framework
        print("🔍 OSINT Reconnaissance Framework")
        print("=" * 50)
        
        framework = OSINTFramework(config_file=args.config)
        
        # Determine modules to run
        modules = args.modules if args.modules else None
        if args.all_modules:
            modules = ['whois', 'dns', 'social', 'breach', 'search']
        
        # Run reconnaissance
        print(f"\n🎯 Target: {args.target}")
        print(f"📦 Modules: {', '.join(modules) if modules else 'all enabled'}")
        print("\n⏳ Running reconnaissance...\n")
        
        results = framework.run_reconnaissance(args.target, modules=modules)
        
        # Generate reports
        if not args.no_report:
            print("\n📊 Generating reports...\n")
            reports = framework.generate_report(args.target, results, output_name=args.output)
            
            print("\n✅ Reconnaissance complete!")
            print("\n📄 Generated reports:")
            for format_type, path in reports.items():
                if path:
                    print(f"  - {format_type.upper()}: {path}")
        else:
            print("\n✅ Reconnaissance complete! (reports skipped)")
        
        print("\n" + "=" * 50)
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Operation cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error: {str(e)}")
        if logger:
            logger.error(f"Framework error: {str(e)}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
