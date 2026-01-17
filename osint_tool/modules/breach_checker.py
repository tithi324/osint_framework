"""
Breach Database Checker Module
Checks for compromised credentials and data breaches
"""

import requests
import hashlib
from typing import Dict, List, Any, Optional
import time
from utils.logger import get_logger
from utils.helpers import is_valid_email, rate_limit

logger = get_logger()


class BreachChecker:
    """Check for data breaches and compromised credentials"""
    
    HIBP_API_BASE = "https://haveibeenpwned.com/api/v3"
    
    def __init__(self, api_key: str = None):
        self.api_key = api_key
        self.session = requests.Session()
        
        if api_key:
            self.session.headers.update({
                'hibp-api-key': api_key,
                'User-Agent': 'OSINT-Framework'
            })
    
    @rate_limit(calls_per_second=0.5)  # HIBP rate limit
    def check_email_breaches(self, email: str) -> Dict[str, Any]:
        """
        Check if email appears in known data breaches
        
        Args:
            email: Email address to check
            
        Returns:
            Dictionary containing breach information
        """
        if not is_valid_email(email):
            logger.error(f"Invalid email: {email}")
            return {"error": "Invalid email"}
        
        if not self.api_key:
            logger.warning("HaveIBeenPwned API key not provided - using limited functionality")
            return self._check_email_breaches_public(email)
        
        logger.info(f"Checking breaches for email: {email}")
        
        try:
            # Check breached account
            response = self.session.get(
                f"{self.HIBP_API_BASE}/breachedaccount/{email}",
                params={'truncateResponse': 'false'}
            )
            
            if response.status_code == 200:
                breaches = response.json()
                
                result = {
                    "email": email,
                    "breached": True,
                    "breach_count": len(breaches),
                    "breaches": []
                }
                
                for breach in breaches:
                    result["breaches"].append({
                        "name": breach.get('Name'),
                        "title": breach.get('Title'),
                        "domain": breach.get('Domain'),
                        "breach_date": breach.get('BreachDate'),
                        "added_date": breach.get('AddedDate'),
                        "modified_date": breach.get('ModifiedDate'),
                        "pwn_count": breach.get('PwnCount'),
                        "description": breach.get('Description'),
                        "data_classes": breach.get('DataClasses', []),
                        "is_verified": breach.get('IsVerified'),
                        "is_sensitive": breach.get('IsSensitive'),
                        "is_retired": breach.get('IsRetired'),
                    })
                
                logger.warning(f"Email {email} found in {len(breaches)} breaches!")
                return result
                
            elif response.status_code == 404:
                logger.info(f"Email {email} not found in breaches")
                return {
                    "email": email,
                    "breached": False,
                    "breach_count": 0,
                    "breaches": []
                }
            else:
                raise Exception(f"API returned status code {response.status_code}")
                
        except Exception as e:
            logger.error(f"Breach check failed for {email}: {str(e)}")
            return {
                "email": email,
                "error": str(e)
            }
    
    def _check_email_breaches_public(self, email: str) -> Dict[str, Any]:
        """
        Check breaches using public endpoint (limited info)
        
        Args:
            email: Email address
            
        Returns:
            Basic breach information
        """
        try:
            # Use the public API (no API key required, but limited data)
            response = requests.get(
                f"{self.HIBP_API_BASE}/breachedaccount/{email}",
                headers={'User-Agent': 'OSINT-Framework'},
                timeout=10
            )
            
            if response.status_code == 200:
                breaches = response.json()
                return {
                    "email": email,
                    "breached": True,
                    "breach_count": len(breaches),
                    "breach_names": [b.get('Name') for b in breaches],
                    "note": "Limited data without API key"
                }
            elif response.status_code == 404:
                return {
                    "email": email,
                    "breached": False,
                    "breach_count": 0
                }
            else:
                return {
                    "email": email,
                    "error": f"Status code: {response.status_code}",
                    "note": "API key required for full access"
                }
                
        except Exception as e:
            logger.error(f"Public breach check failed: {str(e)}")
            return {
                "email": email,
                "error": str(e)
            }
    
    @rate_limit(calls_per_second=0.5)
    def check_password_pwned(self, password: str) -> Dict[str, Any]:
        """
        Check if password has been pwned using k-anonymity
        
        Args:
            password: Password to check
            
        Returns:
            Dictionary with pwned status and count
        """
        logger.info("Checking if password has been pwned")
        
        try:
            # Hash the password
            sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            prefix = sha1_hash[:5]
            suffix = sha1_hash[5:]
            
            # Query HIBP Passwords API (no API key needed)
            response = requests.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                timeout=10
            )
            
            if response.status_code == 200:
                # Check if our hash suffix is in the results
                hashes = response.text.split('\r\n')
                
                for hash_line in hashes:
                    hash_suffix, count = hash_line.split(':')
                    if hash_suffix == suffix:
                        logger.warning(f"Password has been pwned {count} times!")
                        return {
                            "pwned": True,
                            "count": int(count),
                            "message": f"This password has appeared in {count} data breaches"
                        }
                
                logger.info("Password not found in breaches")
                return {
                    "pwned": False,
                    "count": 0,
                    "message": "Password not found in known breaches"
                }
            else:
                raise Exception(f"API returned status code {response.status_code}")
                
        except Exception as e:
            logger.error(f"Password check failed: {str(e)}")
            return {
                "error": str(e)
            }
    
    @rate_limit(calls_per_second=0.5)
    def check_pastes(self, email: str) -> Dict[str, Any]:
        """
        Check if email appears in pastes
        
        Args:
            email: Email address
            
        Returns:
            Dictionary with paste information
        """
        if not self.api_key:
            logger.warning("Paste checking requires API key")
            return {"error": "API key required"}
        
        logger.info(f"Checking pastes for email: {email}")
        
        try:
            response = self.session.get(
                f"{self.HIBP_API_BASE}/pasteaccount/{email}"
            )
            
            if response.status_code == 200:
                pastes = response.json()
                
                result = {
                    "email": email,
                    "found_in_pastes": True,
                    "paste_count": len(pastes),
                    "pastes": []
                }
                
                for paste in pastes:
                    result["pastes"].append({
                        "source": paste.get('Source'),
                        "id": paste.get('Id'),
                        "title": paste.get('Title'),
                        "date": paste.get('Date'),
                        "email_count": paste.get('EmailCount'),
                    })
                
                logger.warning(f"Email {email} found in {len(pastes)} pastes!")
                return result
                
            elif response.status_code == 404:
                logger.info(f"Email {email} not found in pastes")
                return {
                    "email": email,
                    "found_in_pastes": False,
                    "paste_count": 0
                }
            else:
                raise Exception(f"API returned status code {response.status_code}")
                
        except Exception as e:
            logger.error(f"Paste check failed for {email}: {str(e)}")
            return {
                "email": email,
                "error": str(e)
            }
    
    def check_multiple_emails(self, emails: List[str]) -> List[Dict[str, Any]]:
        """
        Check multiple emails for breaches
        
        Args:
            emails: List of email addresses
            
        Returns:
            List of breach results
        """
        logger.info(f"Checking {len(emails)} emails for breaches")
        
        results = []
        for email in emails:
            result = self.check_email_breaches(email)
            results.append(result)
            time.sleep(1.5)  # Rate limiting
        
        return results
    
    def generate_breach_report(self, email_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate summary report from breach results
        
        Args:
            email_results: List of breach check results
            
        Returns:
            Summary report
        """
        total_emails = len(email_results)
        breached_emails = [r for r in email_results if r.get('breached')]
        total_breaches = sum(r.get('breach_count', 0) for r in email_results)
        
        # Collect all unique breaches
        all_breaches = {}
        for result in email_results:
            for breach in result.get('breaches', []):
                breach_name = breach.get('name')
                if breach_name not in all_breaches:
                    all_breaches[breach_name] = breach
        
        return {
            "summary": {
                "total_emails_checked": total_emails,
                "breached_emails": len(breached_emails),
                "total_breaches": total_breaches,
                "unique_breaches": len(all_breaches),
            },
            "breached_emails": breached_emails,
            "all_breaches": list(all_breaches.values()),
        }


def test_breach_checker():
    """Test breach checker functionality"""
    checker = BreachChecker()
    
    # Test email breach check (using a known breached email for testing)
    print("Testing breach check:")
    result = checker.check_email_breaches("test@example.com")
    print(f"Breached: {result.get('breached')}")
    print(f"Breach count: {result.get('breach_count')}")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_breach_checker()
