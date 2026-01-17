"""
WHOIS Reconnaissance Module
Performs domain and IP WHOIS lookups to gather registration information
"""

import whois
import socket
from typing import Dict, Any, Optional
from datetime import datetime
import requests
from utils.logger import get_logger
from utils.helpers import is_valid_domain, is_valid_ip

logger = get_logger()


class WhoisRecon:
    """WHOIS reconnaissance for domains and IP addresses"""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        
    def query_domain(self, domain: str) -> Dict[str, Any]:
        """
        Perform WHOIS lookup for a domain
        
        Args:
            domain: Domain name to query
            
        Returns:
            Dictionary containing WHOIS information
        """
        if not is_valid_domain(domain):
            logger.error(f"Invalid domain: {domain}")
            return {"error": "Invalid domain"}
        
        try:
            logger.info(f"Performing WHOIS lookup for domain: {domain}")
            w = whois.whois(domain)
            
            result = {
                "domain": domain,
                "registrar": w.registrar,
                "whois_server": w.whois_server,
                "creation_date": self._format_date(w.creation_date),
                "expiration_date": self._format_date(w.expiration_date),
                "updated_date": self._format_date(w.updated_date),
                "status": w.status if isinstance(w.status, list) else [w.status] if w.status else [],
                "nameservers": w.name_servers if isinstance(w.name_servers, list) else [w.name_servers] if w.name_servers else [],
                "registrant": {
                    "name": w.name,
                    "organization": w.org,
                    "address": w.address,
                    "city": w.city,
                    "state": w.state,
                    "zipcode": w.zipcode,
                    "country": w.country,
                },
                "contacts": {
                    "registrant_email": w.emails if isinstance(w.emails, list) else [w.emails] if w.emails else [],
                },
                "dnssec": w.dnssec if hasattr(w, 'dnssec') else None,
            }
            
            # Extract metadata
            result["metadata"] = self._extract_metadata(result)
            
            logger.info(f"Successfully retrieved WHOIS data for {domain}")
            return result
            
        except Exception as e:
            logger.error(f"WHOIS lookup failed for {domain}: {str(e)}")
            return {
                "domain": domain,
                "error": str(e),
                "message": "WHOIS lookup failed - domain may be privacy protected or invalid"
            }
    
    def query_ip(self, ip: str) -> Dict[str, Any]:
        """
        Perform WHOIS lookup for an IP address
        
        Args:
            ip: IP address to query
            
        Returns:
            Dictionary containing IP WHOIS information
        """
        if not is_valid_ip(ip):
            logger.error(f"Invalid IP address: {ip}")
            return {"error": "Invalid IP address"}
        
        try:
            logger.info(f"Performing IP WHOIS lookup for: {ip}")
            
            # Use ip-api.com for IP geolocation and ISP info
            response = requests.get(
                f"http://ip-api.com/json/{ip}",
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                
                result = {
                    "ip": ip,
                    "isp": data.get("isp"),
                    "organization": data.get("org"),
                    "as_number": data.get("as"),
                    "country": data.get("country"),
                    "country_code": data.get("countryCode"),
                    "region": data.get("regionName"),
                    "city": data.get("city"),
                    "zip": data.get("zip"),
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                    "timezone": data.get("timezone"),
                    "reverse_dns": self._get_reverse_dns(ip),
                }
                
                logger.info(f"Successfully retrieved IP WHOIS data for {ip}")
                return result
            else:
                raise Exception(f"API returned status code {response.status_code}")
                
        except Exception as e:
            logger.error(f"IP WHOIS lookup failed for {ip}: {str(e)}")
            return {
                "ip": ip,
                "error": str(e),
                "reverse_dns": self._get_reverse_dns(ip),
            }
    
    def _format_date(self, date_value) -> Optional[str]:
        """Format date value to ISO string"""
        if not date_value:
            return None
        
        if isinstance(date_value, list):
            date_value = date_value[0]
        
        if isinstance(date_value, datetime):
            return date_value.isoformat()
        
        return str(date_value)
    
    def _get_reverse_dns(self, ip: str) -> Optional[str]:
        """Get reverse DNS for IP address"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return None
    
    def _extract_metadata(self, whois_data: Dict) -> Dict[str, Any]:
        """Extract useful metadata from WHOIS data"""
        metadata = {
            "hosting_provider": None,
            "dns_provider": None,
            "privacy_protected": False,
        }
        
        # Detect privacy protection
        registrant_name = whois_data.get("registrant", {}).get("name", "")
        if registrant_name and any(keyword in str(registrant_name).lower() for keyword in 
                                   ["privacy", "protected", "redacted", "proxy"]):
            metadata["privacy_protected"] = True
        
        # Extract DNS provider from nameservers
        nameservers = whois_data.get("nameservers", [])
        if nameservers:
            ns_lower = [ns.lower() for ns in nameservers if ns]
            
            # Common DNS providers
            if any("cloudflare" in ns for ns in ns_lower):
                metadata["dns_provider"] = "Cloudflare"
            elif any("awsdns" in ns for ns in ns_lower):
                metadata["dns_provider"] = "AWS Route53"
            elif any("googledomains" in ns for ns in ns_lower):
                metadata["dns_provider"] = "Google Domains"
            elif any("nsone" in ns for ns in ns_lower):
                metadata["dns_provider"] = "NS1"
        
        return metadata


def test_whois():
    """Test WHOIS functionality"""
    recon = WhoisRecon()
    
    # Test domain lookup
    print("Testing domain WHOIS:")
    result = recon.query_domain("example.com")
    print(f"Domain: {result.get('domain')}")
    print(f"Registrar: {result.get('registrar')}")
    print(f"Nameservers: {result.get('nameservers')}")
    print()
    
    # Test IP lookup
    print("Testing IP WHOIS:")
    result = recon.query_ip("8.8.8.8")
    print(f"IP: {result.get('ip')}")
    print(f"ISP: {result.get('isp')}")
    print(f"Organization: {result.get('organization')}")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_whois()
