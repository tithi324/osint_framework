"""
DNS Reconnaissance Module
Performs comprehensive DNS queries and subdomain enumeration
"""

import dns.resolver
import dns.zone
import dns.query
from typing import Dict, List, Any, Optional
from pathlib import Path
import concurrent.futures
from utils.logger import get_logger
from utils.helpers import is_valid_domain

logger = get_logger()


class DNSRecon:
    """DNS reconnaissance and enumeration"""
    
    # DNS record types to query
    RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR']
    
    def __init__(self, timeout: int = 5, max_threads: int = 10):
        self.timeout = timeout
        self.max_threads = max_threads
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
    
    def query_all_records(self, domain: str) -> Dict[str, Any]:
        """
        Query all DNS record types for a domain
        
        Args:
            domain: Domain name to query
            
        Returns:
            Dictionary containing all DNS records
        """
        if not is_valid_domain(domain):
            logger.error(f"Invalid domain: {domain}")
            return {"error": "Invalid domain"}
        
        logger.info(f"Querying DNS records for: {domain}")
        
        results = {
            "domain": domain,
            "records": {},
            "metadata": {}
        }
        
        for record_type in self.RECORD_TYPES:
            records = self._query_record_type(domain, record_type)
            if records:
                results["records"][record_type] = records
        
        # Extract metadata
        results["metadata"] = self._extract_dns_metadata(results["records"])
        
        return results
    
    def _query_record_type(self, domain: str, record_type: str) -> List[str]:
        """Query specific DNS record type"""
        try:
            answers = self.resolver.resolve(domain, record_type)
            records = []
            
            for rdata in answers:
                if record_type == 'MX':
                    records.append({
                        "priority": rdata.preference,
                        "server": str(rdata.exchange)
                    })
                elif record_type == 'SOA':
                    records.append({
                        "mname": str(rdata.mname),
                        "rname": str(rdata.rname),
                        "serial": rdata.serial,
                        "refresh": rdata.refresh,
                        "retry": rdata.retry,
                        "expire": rdata.expire,
                        "minimum": rdata.minimum,
                    })
                elif record_type == 'TXT':
                    # Join TXT record parts
                    txt_data = b''.join(rdata.strings).decode('utf-8', errors='ignore')
                    records.append(txt_data)
                else:
                    records.append(str(rdata))
            
            if records:
                logger.debug(f"Found {len(records)} {record_type} records for {domain}")
            
            return records
            
        except dns.resolver.NXDOMAIN:
            logger.debug(f"Domain {domain} does not exist")
            return []
        except dns.resolver.NoAnswer:
            logger.debug(f"No {record_type} records found for {domain}")
            return []
        except dns.resolver.Timeout:
            logger.warning(f"DNS query timeout for {domain} ({record_type})")
            return []
        except Exception as e:
            logger.debug(f"Error querying {record_type} for {domain}: {str(e)}")
            return []
    
    def enumerate_subdomains(self, domain: str, wordlist_path: str = None, 
                            max_subdomains: int = 100) -> List[Dict[str, Any]]:
        """
        Enumerate subdomains using wordlist
        
        Args:
            domain: Base domain
            wordlist_path: Path to subdomain wordlist
            max_subdomains: Maximum subdomains to test
            
        Returns:
            List of discovered subdomains with their records
        """
        if not is_valid_domain(domain):
            logger.error(f"Invalid domain: {domain}")
            return []
        
        logger.info(f"Starting subdomain enumeration for: {domain}")
        
        # Load wordlist
        subdomains = self._load_wordlist(wordlist_path, max_subdomains)
        
        discovered = []
        
        # Use thread pool for concurrent queries
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = {
                executor.submit(self._check_subdomain, subdomain, domain): subdomain 
                for subdomain in subdomains
            }
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)
                    logger.info(f"Found subdomain: {result['subdomain']}")
        
        logger.info(f"Discovered {len(discovered)} subdomains for {domain}")
        return discovered
    
    def _check_subdomain(self, subdomain: str, domain: str) -> Optional[Dict[str, Any]]:
        """Check if subdomain exists and get its records"""
        full_domain = f"{subdomain}.{domain}"
        
        try:
            # Try A record first (most common)
            answers = self.resolver.resolve(full_domain, 'A')
            ips = [str(rdata) for rdata in answers]
            
            return {
                "subdomain": full_domain,
                "ips": ips,
                "cname": self._get_cname(full_domain)
            }
        except Exception:
            return None
    
    def _get_cname(self, domain: str) -> Optional[str]:
        """Get CNAME record for domain"""
        try:
            answers = self.resolver.resolve(domain, 'CNAME')
            return str(answers[0])
        except Exception:
            return None
    
    def _load_wordlist(self, wordlist_path: str = None, max_items: int = 100) -> List[str]:
        """Load subdomain wordlist"""
        if wordlist_path is None:
            wordlist_path = Path(__file__).parent.parent / "data" / "subdomains.txt"
        
        try:
            with open(wordlist_path, 'r') as f:
                subdomains = [line.strip() for line in f if line.strip()]
                return subdomains[:max_items]
        except Exception as e:
            logger.error(f"Failed to load wordlist: {str(e)}")
            # Return default common subdomains
            return ['www', 'mail', 'ftp', 'admin', 'blog', 'dev', 'api', 'test']
    
    def attempt_zone_transfer(self, domain: str) -> Dict[str, Any]:
        """
        Attempt DNS zone transfer (usually fails on properly configured servers)
        
        Args:
            domain: Domain to attempt zone transfer
            
        Returns:
            Dictionary with zone transfer results
        """
        logger.info(f"Attempting zone transfer for: {domain}")
        
        result = {
            "domain": domain,
            "vulnerable": False,
            "records": []
        }
        
        try:
            # Get nameservers
            ns_records = self._query_record_type(domain, 'NS')
            
            for ns in ns_records:
                try:
                    # Attempt zone transfer
                    zone = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=self.timeout))
                    
                    # If we get here, zone transfer succeeded (misconfiguration!)
                    result["vulnerable"] = True
                    result["nameserver"] = ns
                    
                    for name, node in zone.nodes.items():
                        for rdataset in node.rdatasets:
                            result["records"].append({
                                "name": str(name),
                                "type": dns.rdatatype.to_text(rdataset.rdtype),
                                "data": [str(rdata) for rdata in rdataset]
                            })
                    
                    logger.warning(f"Zone transfer successful on {ns} - SECURITY ISSUE!")
                    break
                    
                except Exception:
                    continue
            
            if not result["vulnerable"]:
                logger.info(f"Zone transfer properly restricted for {domain}")
                
        except Exception as e:
            logger.error(f"Zone transfer attempt failed: {str(e)}")
        
        return result
    
    def _extract_dns_metadata(self, records: Dict) -> Dict[str, Any]:
        """Extract metadata from DNS records"""
        metadata = {
            "email_servers": [],
            "spf_record": None,
            "dmarc_record": None,
            "has_ipv6": False,
            "cdn_detected": None,
        }
        
        # Extract email servers from MX records
        if 'MX' in records:
            metadata["email_servers"] = [mx["server"] for mx in records['MX']]
        
        # Parse TXT records for SPF and DMARC
        if 'TXT' in records:
            for txt in records['TXT']:
                if txt.startswith('v=spf1'):
                    metadata["spf_record"] = txt
                elif txt.startswith('v=DMARC1'):
                    metadata["dmarc_record"] = txt
        
        # Check for IPv6
        if 'AAAA' in records:
            metadata["has_ipv6"] = True
        
        # Detect CDN from CNAME
        if 'CNAME' in records:
            cname = records['CNAME'][0].lower() if records['CNAME'] else ""
            if 'cloudflare' in cname:
                metadata["cdn_detected"] = "Cloudflare"
            elif 'cloudfront' in cname:
                metadata["cdn_detected"] = "AWS CloudFront"
            elif 'akamai' in cname:
                metadata["cdn_detected"] = "Akamai"
        
        return metadata


def test_dns():
    """Test DNS functionality"""
    recon = DNSRecon()
    
    # Test DNS records
    print("Testing DNS records:")
    result = recon.query_all_records("example.com")
    print(f"Domain: {result.get('domain')}")
    print(f"Records found: {list(result.get('records', {}).keys())}")
    print(f"Metadata: {result.get('metadata')}")
    print()
    
    # Test subdomain enumeration
    print("Testing subdomain enumeration:")
    subdomains = recon.enumerate_subdomains("example.com", max_subdomains=10)
    print(f"Found {len(subdomains)} subdomains")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_dns()
