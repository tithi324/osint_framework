"""
Target Profiler Module
Aggregates and correlates data from all reconnaissance sources
"""

from typing import Dict, List, Any, Optional
from datetime import datetime
from collections import defaultdict
from utils.logger import get_logger
from utils.helpers import generate_email_variations, is_valid_email

logger = get_logger()


class Profiler:
    """Aggregate and correlate reconnaissance data into target profiles"""
    
    def __init__(self):
        self.profile = {}
    
    def create_profile(self, target: str, recon_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create comprehensive target profile from reconnaissance data
        
        Args:
            target: Target identifier (domain, organization, etc.)
            recon_data: Dictionary containing all reconnaissance results
            
        Returns:
            Comprehensive target profile
        """
        logger.info(f"Creating profile for target: {target}")
        
        profile = {
            "target": target,
            "generated_at": datetime.now().isoformat(),
            "summary": {},
            "infrastructure": {},
            "people": {},
            "security": {},
            "timeline": [],
            "relationships": [],
        }
        
        # Process WHOIS data
        if 'whois' in recon_data:
            profile["infrastructure"]["whois"] = recon_data['whois']
            self._extract_whois_info(profile, recon_data['whois'])
        
        # Process DNS data
        if 'dns' in recon_data:
            profile["infrastructure"]["dns"] = recon_data['dns']
            self._extract_dns_info(profile, recon_data['dns'])
        
        # Process social intelligence
        if 'social' in recon_data:
            profile["people"]["social"] = recon_data['social']
            self._extract_social_info(profile, recon_data['social'])
        
        # Process breach data
        if 'breaches' in recon_data:
            profile["security"]["breaches"] = recon_data['breaches']
            self._extract_breach_info(profile, recon_data['breaches'])
        
        # Process search results
        if 'search' in recon_data:
            profile["infrastructure"]["search"] = recon_data['search']
            self._extract_search_info(profile, recon_data['search'])
        
        # Generate summary
        profile["summary"] = self._generate_summary(profile)
        
        # Build timeline
        profile["timeline"] = self._build_timeline(profile)
        
        # Map relationships
        profile["relationships"] = self._map_relationships(profile)
        
        logger.info(f"Profile created for {target}")
        return profile
    
    def _extract_whois_info(self, profile: Dict, whois_data: Dict):
        """Extract information from WHOIS data"""
        if 'domain' in whois_data:
            profile["infrastructure"]["domain"] = whois_data.get('domain')
            profile["infrastructure"]["registrar"] = whois_data.get('registrar')
            profile["infrastructure"]["nameservers"] = whois_data.get('nameservers', [])
            
            # Add to timeline
            if whois_data.get('creation_date'):
                profile["timeline"].append({
                    "date": whois_data['creation_date'],
                    "event": "Domain registered",
                    "source": "WHOIS"
                })
    
    def _extract_dns_info(self, profile: Dict, dns_data: Dict):
        """Extract information from DNS data"""
        records = dns_data.get('records', {})
        
        # Extract IPs
        if 'A' in records:
            profile["infrastructure"]["ipv4_addresses"] = records['A']
        
        if 'AAAA' in records:
            profile["infrastructure"]["ipv6_addresses"] = records['AAAA']
        
        # Extract mail servers
        if 'MX' in records:
            profile["infrastructure"]["mail_servers"] = records['MX']
        
        # Extract subdomains
        if 'subdomains' in dns_data:
            profile["infrastructure"]["subdomains"] = dns_data['subdomains']
        
        # Extract metadata
        if 'metadata' in dns_data:
            profile["infrastructure"]["dns_metadata"] = dns_data['metadata']
    
    def _extract_social_info(self, profile: Dict, social_data: Dict):
        """Extract information from social intelligence"""
        # GitHub users
        if 'github' in social_data:
            github = social_data['github']
            
            if 'users' in github:
                profile["people"]["github_users"] = github['users']
                
                # Extract emails from GitHub
                for user in github['users']:
                    if user.get('email'):
                        if 'emails' not in profile["people"]:
                            profile["people"]["emails"] = []
                        
                        profile["people"]["emails"].append({
                            "email": user['email'],
                            "source": "GitHub",
                            "name": user.get('name'),
                            "username": user.get('username'),
                        })
            
            if 'repositories' in github:
                profile["infrastructure"]["github_repos"] = github['repositories']
        
        # Collected emails
        if 'emails' in social_data:
            if 'emails' not in profile["people"]:
                profile["people"]["emails"] = []
            profile["people"]["emails"].extend(social_data['emails'])
    
    def _extract_breach_info(self, profile: Dict, breach_data: Dict):
        """Extract information from breach data"""
        if isinstance(breach_data, list):
            breached_emails = [b for b in breach_data if b.get('breached')]
            
            profile["security"]["breached_count"] = len(breached_emails)
            profile["security"]["total_breaches"] = sum(
                b.get('breach_count', 0) for b in breach_data
            )
            
            # Collect unique breaches
            all_breaches = {}
            for result in breach_data:
                for breach in result.get('breaches', []):
                    breach_name = breach.get('name')
                    if breach_name and breach_name not in all_breaches:
                        all_breaches[breach_name] = breach
                        
                        # Add to timeline
                        if breach.get('breach_date'):
                            profile["timeline"].append({
                                "date": breach['breach_date'],
                                "event": f"Data breach: {breach.get('title', breach_name)}",
                                "source": "HaveIBeenPwned",
                                "severity": "high"
                            })
            
            profile["security"]["unique_breaches"] = list(all_breaches.values())
    
    def _extract_search_info(self, profile: Dict, search_data: Dict):
        """Extract information from search results"""
        # Shodan results
        if 'shodan' in search_data:
            profile["infrastructure"]["exposed_services"] = search_data['shodan']
        
        # Wayback Machine
        if 'wayback' in search_data:
            profile["infrastructure"]["historical_snapshots"] = search_data['wayback']
        
        # Certificate Transparency
        if 'certificates' in search_data:
            profile["infrastructure"]["ssl_certificates"] = search_data['certificates']
    
    def _generate_summary(self, profile: Dict) -> Dict[str, Any]:
        """Generate profile summary statistics"""
        summary = {
            "total_subdomains": len(profile["infrastructure"].get("subdomains", [])),
            "total_ips": len(profile["infrastructure"].get("ipv4_addresses", [])) + 
                        len(profile["infrastructure"].get("ipv6_addresses", [])),
            "total_emails": len(profile["people"].get("emails", [])),
            "total_github_users": len(profile["people"].get("github_users", [])),
            "total_github_repos": len(profile["infrastructure"].get("github_repos", [])),
            "total_breaches": profile["security"].get("total_breaches", 0),
            "breached_emails": profile["security"].get("breached_count", 0),
            "exposed_services": len(profile["infrastructure"].get("exposed_services", [])),
        }
        
        # Risk assessment
        risk_score = 0
        risk_factors = []
        
        if summary["total_breaches"] > 0:
            risk_score += min(summary["total_breaches"] * 10, 40)
            risk_factors.append(f"{summary['breached_emails']} breached email(s)")
        
        if summary["exposed_services"] > 0:
            risk_score += min(summary["exposed_services"] * 5, 30)
            risk_factors.append(f"{summary['exposed_services']} exposed service(s)")
        
        if len(profile["infrastructure"].get("subdomains", [])) > 50:
            risk_score += 10
            risk_factors.append("Large attack surface")
        
        summary["risk_score"] = min(risk_score, 100)
        summary["risk_level"] = (
            "Critical" if risk_score >= 70 else
            "High" if risk_score >= 50 else
            "Medium" if risk_score >= 30 else
            "Low"
        )
        summary["risk_factors"] = risk_factors
        
        return summary
    
    def _build_timeline(self, profile: Dict) -> List[Dict[str, Any]]:
        """Build chronological timeline of events"""
        timeline = profile.get("timeline", [])
        
        # Sort by date
        timeline.sort(key=lambda x: x.get('date', ''), reverse=True)
        
        return timeline
    
    def _map_relationships(self, profile: Dict) -> List[Dict[str, Any]]:
        """Map relationships between entities"""
        relationships = []
        
        target = profile.get("target")
        
        # Domain to IPs
        for ip in profile["infrastructure"].get("ipv4_addresses", []):
            relationships.append({
                "source": target,
                "target": ip,
                "type": "resolves_to",
                "category": "infrastructure"
            })
        
        # Domain to subdomains
        for subdomain in profile["infrastructure"].get("subdomains", []):
            relationships.append({
                "source": target,
                "target": subdomain.get("subdomain"),
                "type": "has_subdomain",
                "category": "infrastructure"
            })
        
        # People to organization
        for email in profile["people"].get("emails", []):
            relationships.append({
                "source": email.get("email"),
                "target": target,
                "type": "works_for",
                "category": "people",
                "name": email.get("name")
            })
        
        # GitHub repos to organization
        for repo in profile["infrastructure"].get("github_repos", []):
            relationships.append({
                "source": repo.get("full_name"),
                "target": target,
                "type": "owned_by",
                "category": "infrastructure"
            })
        
        return relationships
    
    def predict_emails(self, profile: Dict, first_names: List[str], 
                      last_names: List[str]) -> List[str]:
        """
        Predict email addresses based on known patterns
        
        Args:
            profile: Target profile
            first_names: List of first names
            last_names: List of last names
            
        Returns:
            List of predicted email addresses
        """
        domain = profile.get("target")
        known_emails = [e.get("email") for e in profile["people"].get("emails", [])]
        
        # Detect email pattern from known emails
        # For simplicity, generate common patterns
        
        predicted = []
        for first in first_names:
            for last in last_names:
                variations = generate_email_variations(first, last, domain)
                predicted.extend(variations)
        
        # Filter out known emails
        predicted = [e for e in predicted if e not in known_emails]
        
        return list(set(predicted))


def test_profiler():
    """Test profiler functionality"""
    profiler = Profiler()
    
    # Sample data
    recon_data = {
        "whois": {
            "domain": "example.com",
            "registrar": "Example Registrar",
            "creation_date": "2000-01-01T00:00:00"
        },
        "dns": {
            "records": {
                "A": ["93.184.216.34"],
                "MX": [{"priority": 10, "server": "mail.example.com"}]
            }
        }
    }
    
    profile = profiler.create_profile("example.com", recon_data)
    print(f"Profile created for: {profile['target']}")
    print(f"Summary: {profile['summary']}")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_profiler()
