"""
Social Media Intelligence Module
Gathers information from social media platforms and code repositories
"""

import requests
from typing import Dict, List, Any, Optional
from github import Github
from bs4 import BeautifulSoup
import time
from utils.logger import get_logger
from utils.helpers import extract_emails_from_text, is_valid_email, rate_limit

logger = get_logger()


class SocialIntel:
    """Social media and people search intelligence"""
    
    def __init__(self, github_token: str = None, user_agent: str = None):
        self.github_token = github_token
        self.user_agent = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': self.user_agent})
        
        # Initialize GitHub client if token provided
        self.github = Github(github_token) if github_token else None
    
    def search_github_repos(self, query: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Search GitHub repositories
        
        Args:
            query: Search query (e.g., organization name, domain)
            max_results: Maximum results to return
            
        Returns:
            List of repository information
        """
        logger.info(f"Searching GitHub repositories for: {query}")
        
        results = []
        
        try:
            if self.github:
                # Use authenticated API for higher rate limits
                repos = self.github.search_repositories(query=query)
                
                for repo in repos[:max_results]:
                    results.append({
                        "name": repo.name,
                        "full_name": repo.full_name,
                        "description": repo.description,
                        "url": repo.html_url,
                        "owner": repo.owner.login,
                        "stars": repo.stargazers_count,
                        "forks": repo.forks_count,
                        "language": repo.language,
                        "created_at": repo.created_at.isoformat() if repo.created_at else None,
                        "updated_at": repo.updated_at.isoformat() if repo.updated_at else None,
                    })
            else:
                # Use unauthenticated API (lower rate limits)
                response = self.session.get(
                    f"https://api.github.com/search/repositories?q={query}&per_page={max_results}"
                )
                
                if response.status_code == 200:
                    data = response.json()
                    for repo in data.get('items', []):
                        results.append({
                            "name": repo['name'],
                            "full_name": repo['full_name'],
                            "description": repo.get('description'),
                            "url": repo['html_url'],
                            "owner": repo['owner']['login'],
                            "stars": repo['stargazers_count'],
                            "forks": repo['forks_count'],
                            "language": repo.get('language'),
                        })
            
            logger.info(f"Found {len(results)} GitHub repositories")
            return results
            
        except Exception as e:
            logger.error(f"GitHub search failed: {str(e)}")
            return []
    
    def search_github_users(self, query: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Search GitHub users
        
        Args:
            query: Search query (e.g., organization name)
            max_results: Maximum results to return
            
        Returns:
            List of user information
        """
        logger.info(f"Searching GitHub users for: {query}")
        
        results = []
        
        try:
            if self.github:
                users = self.github.search_users(query=query)
                
                for user in users[:max_results]:
                    results.append({
                        "username": user.login,
                        "name": user.name,
                        "email": user.email,
                        "bio": user.bio,
                        "company": user.company,
                        "location": user.location,
                        "blog": user.blog,
                        "twitter": user.twitter_username,
                        "profile_url": user.html_url,
                        "avatar_url": user.avatar_url,
                        "followers": user.followers,
                        "following": user.following,
                        "public_repos": user.public_repos,
                    })
            else:
                response = self.session.get(
                    f"https://api.github.com/search/users?q={query}&per_page={max_results}"
                )
                
                if response.status_code == 200:
                    data = response.json()
                    for user in data.get('items', []):
                        results.append({
                            "username": user['login'],
                            "profile_url": user['html_url'],
                            "avatar_url": user['avatar_url'],
                        })
            
            logger.info(f"Found {len(results)} GitHub users")
            return results
            
        except Exception as e:
            logger.error(f"GitHub user search failed: {str(e)}")
            return []
    
    def search_github_code(self, query: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Search GitHub code for potential secrets or configuration
        
        Args:
            query: Search query (e.g., domain name, API keys)
            max_results: Maximum results to return
            
        Returns:
            List of code matches
        """
        logger.info(f"Searching GitHub code for: {query}")
        
        results = []
        
        try:
            if self.github:
                code_results = self.github.search_code(query=query)
                
                for code in code_results[:max_results]:
                    results.append({
                        "name": code.name,
                        "path": code.path,
                        "repository": code.repository.full_name,
                        "url": code.html_url,
                        "sha": code.sha,
                    })
                
                logger.info(f"Found {len(results)} code matches")
            else:
                logger.warning("GitHub code search requires authentication")
            
            return results
            
        except Exception as e:
            logger.error(f"GitHub code search failed: {str(e)}")
            return []
    
    @rate_limit(calls_per_second=0.5)
    def search_linkedin_profiles(self, company: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Search for LinkedIn profiles (basic web scraping approach)
        Note: This is a simplified version. Full implementation would require
        LinkedIn API access or more sophisticated scraping.
        
        Args:
            company: Company name to search
            max_results: Maximum results
            
        Returns:
            List of profile information
        """
        logger.info(f"Searching LinkedIn profiles for company: {company}")
        logger.warning("LinkedIn scraping is limited without API access")
        
        # This is a placeholder - actual implementation would require:
        # 1. LinkedIn API credentials
        # 2. Or sophisticated web scraping with authentication
        # 3. Compliance with LinkedIn's terms of service
        
        return []
    
    def extract_emails_from_website(self, url: str) -> List[str]:
        """
        Extract email addresses from a website
        
        Args:
            url: Website URL
            
        Returns:
            List of email addresses found
        """
        logger.info(f"Extracting emails from: {url}")
        
        try:
            response = self.session.get(url, timeout=10)
            
            if response.status_code == 200:
                # Extract from HTML
                emails = extract_emails_from_text(response.text)
                
                # Also check common pages
                common_pages = ['/contact', '/about', '/team', '/staff']
                for page in common_pages:
                    try:
                        page_url = url.rstrip('/') + page
                        page_response = self.session.get(page_url, timeout=5)
                        if page_response.status_code == 200:
                            page_emails = extract_emails_from_text(page_response.text)
                            emails.extend(page_emails)
                    except Exception:
                        continue
                
                # Remove duplicates and filter valid emails
                emails = list(set([email for email in emails if is_valid_email(email)]))
                
                logger.info(f"Found {len(emails)} email addresses")
                return emails
            
        except Exception as e:
            logger.error(f"Failed to extract emails from {url}: {str(e)}")
        
        return []
    
    def search_twitter_profiles(self, query: str) -> List[Dict[str, Any]]:
        """
        Search Twitter/X profiles
        Note: Requires Twitter API access for full functionality
        
        Args:
            query: Search query
            
        Returns:
            List of profile information
        """
        logger.info(f"Searching Twitter profiles for: {query}")
        logger.warning("Twitter search requires API access")
        
        # Placeholder - would require Twitter API credentials
        return []
    
    def aggregate_social_intelligence(self, target: str) -> Dict[str, Any]:
        """
        Aggregate intelligence from all social sources
        
        Args:
            target: Target organization or domain
            
        Returns:
            Aggregated social intelligence
        """
        logger.info(f"Aggregating social intelligence for: {target}")
        
        result = {
            "target": target,
            "github": {
                "repositories": self.search_github_repos(target, max_results=20),
                "users": self.search_github_users(target, max_results=20),
                "code_matches": self.search_github_code(target, max_results=10),
            },
            "emails": [],
            "profiles": [],
        }
        
        # Extract emails from GitHub users
        for user in result["github"]["users"]:
            if user.get("email"):
                result["emails"].append({
                    "email": user["email"],
                    "source": "GitHub",
                    "name": user.get("name"),
                    "username": user.get("username"),
                })
        
        return result


def test_social_intel():
    """Test social intelligence functionality"""
    intel = SocialIntel()
    
    # Test GitHub search
    print("Testing GitHub repository search:")
    repos = intel.search_github_repos("example", max_results=3)
    print(f"Found {len(repos)} repositories")
    
    print("\nTesting GitHub user search:")
    users = intel.search_github_users("example", max_results=3)
    print(f"Found {len(users)} users")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_social_intel()
