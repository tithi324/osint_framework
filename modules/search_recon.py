"""
Search Engine Reconnaissance Module
Performs intelligence gathering using search engines and web archives
"""

import requests
from typing import Dict, List, Any, Optional
import time
from bs4 import BeautifulSoup
from utils.logger import get_logger
from utils.helpers import extract_emails_from_text, extract_urls_from_text, rate_limit

logger = get_logger()


class SearchRecon:
    """Search engine and web archive reconnaissance"""
    
    def __init__(self, shodan_api_key: str = None, google_api_key: str = None, 
                 google_cse_id: str = None):
        self.shodan_api_key = shodan_api_key
        self.google_api_key = google_api_key
        self.google_cse_id = google_cse_id
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # Initialize Shodan if API key provided
        self.shodan = None
        if shodan_api_key:
            try:
                import shodan
                self.shodan = shodan.Shodan(shodan_api_key)
            except ImportError:
                logger.warning("Shodan library not installed")
    
    def shodan_search(self, query: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Search Shodan for exposed services
        
        Args:
            query: Shodan search query (e.g., domain, IP, organization)
            max_results: Maximum results to return
            
        Returns:
            List of discovered services
        """
        if not self.shodan:
            logger.warning("Shodan API not available")
            return []
        
        logger.info(f"Searching Shodan for: {query}")
        
        try:
            results = self.shodan.search(query, limit=max_results)
            
            services = []
            for result in results['matches']:
                services.append({
                    "ip": result.get('ip_str'),
                    "port": result.get('port'),
                    "protocol": result.get('transport'),
                    "service": result.get('product'),
                    "version": result.get('version'),
                    "organization": result.get('org'),
                    "location": {
                        "country": result.get('location', {}).get('country_name'),
                        "city": result.get('location', {}).get('city'),
                    },
                    "hostnames": result.get('hostnames', []),
                    "domains": result.get('domains', []),
                    "timestamp": result.get('timestamp'),
                    "data": result.get('data', '')[:500],  # Truncate banner
                })
            
            logger.info(f"Found {len(services)} services on Shodan")
            return services
            
        except Exception as e:
            logger.error(f"Shodan search failed: {str(e)}")
            return []
    
    def shodan_host_lookup(self, ip: str) -> Dict[str, Any]:
        """
        Get detailed information about a host from Shodan
        
        Args:
            ip: IP address
            
        Returns:
            Host information
        """
        if not self.shodan:
            logger.warning("Shodan API not available")
            return {}
        
        logger.info(f"Looking up host on Shodan: {ip}")
        
        try:
            host = self.shodan.host(ip)
            
            return {
                "ip": host.get('ip_str'),
                "organization": host.get('org'),
                "operating_system": host.get('os'),
                "ports": host.get('ports', []),
                "hostnames": host.get('hostnames', []),
                "domains": host.get('domains', []),
                "location": {
                    "country": host.get('country_name'),
                    "city": host.get('city'),
                    "latitude": host.get('latitude'),
                    "longitude": host.get('longitude'),
                },
                "services": [
                    {
                        "port": item.get('port'),
                        "protocol": item.get('transport'),
                        "service": item.get('product'),
                        "version": item.get('version'),
                    }
                    for item in host.get('data', [])
                ],
                "vulnerabilities": host.get('vulns', []),
                "tags": host.get('tags', []),
            }
            
        except Exception as e:
            logger.error(f"Shodan host lookup failed: {str(e)}")
            return {"error": str(e)}
    
    @rate_limit(calls_per_second=0.5)
    def google_search(self, query: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Perform Google search using Custom Search API
        
        Args:
            query: Search query
            max_results: Maximum results
            
        Returns:
            List of search results
        """
        if not self.google_api_key or not self.google_cse_id:
            logger.warning("Google Custom Search API not configured")
            return []
        
        logger.info(f"Performing Google search: {query}")
        
        try:
            results = []
            start_index = 1
            
            while len(results) < max_results:
                response = requests.get(
                    "https://www.googleapis.com/customsearch/v1",
                    params={
                        'key': self.google_api_key,
                        'cx': self.google_cse_id,
                        'q': query,
                        'start': start_index,
                        'num': min(10, max_results - len(results))
                    },
                    timeout=10
                )
                
                if response.status_code == 200:
                    data = response.json()
                    
                    for item in data.get('items', []):
                        results.append({
                            "title": item.get('title'),
                            "link": item.get('link'),
                            "snippet": item.get('snippet'),
                            "displayLink": item.get('displayLink'),
                        })
                    
                    # Check if there are more results
                    if 'nextPage' not in data.get('queries', {}):
                        break
                    
                    start_index += 10
                else:
                    logger.error(f"Google API error: {response.status_code}")
                    break
            
            logger.info(f"Found {len(results)} Google results")
            return results
            
        except Exception as e:
            logger.error(f"Google search failed: {str(e)}")
            return []
    
    def google_dork_emails(self, domain: str) -> List[str]:
        """
        Use Google dorking to find email addresses
        
        Args:
            domain: Target domain
            
        Returns:
            List of email addresses
        """
        logger.info(f"Google dorking for emails: {domain}")
        
        # Google dork queries for email discovery
        dorks = [
            f'site:{domain} "@{domain}"',
            f'site:{domain} "email" OR "contact"',
            f'intext:"@{domain}"',
        ]
        
        emails = set()
        
        for dork in dorks:
            results = self.google_search(dork, max_results=10)
            
            for result in results:
                # Extract emails from snippets
                snippet_emails = extract_emails_from_text(result.get('snippet', ''))
                emails.update(snippet_emails)
        
        # Filter to only emails from target domain
        domain_emails = [email for email in emails if domain in email.lower()]
        
        logger.info(f"Found {len(domain_emails)} emails via Google dorking")
        return domain_emails
    
    @rate_limit(calls_per_second=1.0)
    def wayback_machine_search(self, url: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Search Internet Archive Wayback Machine for historical snapshots
        
        Args:
            url: URL to search
            limit: Maximum snapshots to return
            
        Returns:
            List of historical snapshots
        """
        logger.info(f"Searching Wayback Machine for: {url}")
        
        try:
            # Get available snapshots
            response = requests.get(
                f"http://web.archive.org/cdx/search/cdx",
                params={
                    'url': url,
                    'output': 'json',
                    'limit': limit,
                    'fl': 'timestamp,original,statuscode,mimetype'
                },
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                
                if len(data) > 1:  # First row is headers
                    snapshots = []
                    
                    for row in data[1:]:  # Skip header row
                        timestamp, original, statuscode, mimetype = row
                        
                        # Format timestamp to readable date
                        year = timestamp[:4]
                        month = timestamp[4:6]
                        day = timestamp[6:8]
                        time_str = timestamp[8:14]
                        
                        snapshots.append({
                            "timestamp": timestamp,
                            "date": f"{year}-{month}-{day}",
                            "time": f"{time_str[:2]}:{time_str[2:4]}:{time_str[4:6]}",
                            "url": original,
                            "archive_url": f"http://web.archive.org/web/{timestamp}/{original}",
                            "status_code": statuscode,
                            "mime_type": mimetype,
                        })
                    
                    logger.info(f"Found {len(snapshots)} Wayback Machine snapshots")
                    return snapshots
                else:
                    logger.info(f"No snapshots found for {url}")
                    return []
            else:
                logger.error(f"Wayback Machine API error: {response.status_code}")
                return []
                
        except Exception as e:
            logger.error(f"Wayback Machine search failed: {str(e)}")
            return []
    
    def certificate_transparency_search(self, domain: str) -> List[Dict[str, Any]]:
        """
        Search Certificate Transparency logs for subdomains
        
        Args:
            domain: Domain to search
            
        Returns:
            List of certificates and subdomains
        """
        logger.info(f"Searching Certificate Transparency logs for: {domain}")
        
        try:
            # Use crt.sh for CT log search
            response = requests.get(
                f"https://crt.sh/",
                params={'q': f'%.{domain}', 'output': 'json'},
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                
                certificates = []
                subdomains = set()
                
                for cert in data:
                    name_value = cert.get('name_value', '')
                    
                    # Extract subdomains
                    for name in name_value.split('\n'):
                        name = name.strip()
                        if name and domain in name:
                            subdomains.add(name.replace('*.', ''))
                    
                    certificates.append({
                        "id": cert.get('id'),
                        "issuer": cert.get('issuer_name'),
                        "common_name": cert.get('common_name'),
                        "name_value": name_value,
                        "not_before": cert.get('not_before'),
                        "not_after": cert.get('not_after'),
                    })
                
                logger.info(f"Found {len(certificates)} certificates and {len(subdomains)} subdomains")
                
                return {
                    "certificates": certificates[:50],  # Limit results
                    "subdomains": sorted(list(subdomains))
                }
            else:
                logger.error(f"CT log search failed: {response.status_code}")
                return {"certificates": [], "subdomains": []}
                
        except Exception as e:
            logger.error(f"Certificate Transparency search failed: {str(e)}")
            return {"certificates": [], "subdomains": []}


def test_search_recon():
    """Test search reconnaissance functionality"""
    recon = SearchRecon()
    
    # Test Wayback Machine
    print("Testing Wayback Machine:")
    snapshots = recon.wayback_machine_search("example.com", limit=5)
    print(f"Found {len(snapshots)} snapshots")
    
    # Test Certificate Transparency
    print("\nTesting Certificate Transparency:")
    ct_results = recon.certificate_transparency_search("example.com")
    print(f"Found {len(ct_results.get('subdomains', []))} subdomains via CT logs")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_search_recon()
