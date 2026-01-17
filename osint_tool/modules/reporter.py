"""
Report Generator Module
Creates comprehensive reports in various formats
"""

from typing import Dict, List, Any, Optional
from pathlib import Path
from datetime import datetime
import json
import csv
from jinja2 import Template
from utils.logger import get_logger

logger = get_logger()


class Reporter:
    """Generate comprehensive OSINT reports"""
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_html_report(self, profile: Dict[str, Any], 
                            visualizations: Dict[str, str] = None,
                            output_file: str = None) -> str:
        """
        Generate HTML report
        
        Args:
            profile: Target profile
            visualizations: Dictionary of visualization file paths
            output_file: Output filename
            
        Returns:
            Path to generated HTML file
        """
        logger.info("Generating HTML report")
        
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"osint_report_{profile.get('target')}_{timestamp}.html"
        
        try:
            html_content = self._create_html_content(profile, visualizations)
            
            output_path = self.output_dir / output_file
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            logger.info(f"HTML report generated: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {str(e)}")
            return ""
    
    def _create_html_content(self, profile: Dict[str, Any], 
                            visualizations: Dict[str, str] = None) -> str:
        """Create HTML content from profile"""
        
        template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OSINT Report - {{ target }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        
        h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .subtitle {
            font-size: 1.1em;
            opacity: 0.9;
        }
        
        .section {
            background: white;
            padding: 30px;
            margin-bottom: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        h2 {
            color: #667eea;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }
        
        h3 {
            color: #764ba2;
            margin-top: 20px;
            margin-bottom: 10px;
        }
        
        .risk-badge {
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 1.1em;
        }
        
        .risk-low { background: #2ecc71; color: white; }
        .risk-medium { background: #f39c12; color: white; }
        .risk-high { background: #e67e22; color: white; }
        .risk-critical { background: #e74c3c; color: white; }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        
        .stat-card {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }
        
        .stat-value {
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }
        
        .stat-label {
            font-size: 0.9em;
            opacity: 0.9;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        
        th {
            background: #667eea;
            color: white;
            font-weight: bold;
        }
        
        tr:hover {
            background: #f5f5f5;
        }
        
        .breach-item {
            background: #fff3cd;
            border-left: 4px solid #f39c12;
            padding: 15px;
            margin: 10px 0;
            border-radius: 5px;
        }
        
        .breach-critical {
            background: #f8d7da;
            border-left-color: #e74c3c;
        }
        
        .visualization {
            margin: 20px 0;
            text-align: center;
        }
        
        .visualization img {
            max-width: 100%;
            height: auto;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        
        .timeline-item {
            border-left: 3px solid #667eea;
            padding-left: 20px;
            margin: 15px 0;
            position: relative;
        }
        
        .timeline-item::before {
            content: '';
            width: 12px;
            height: 12px;
            background: #667eea;
            border-radius: 50%;
            position: absolute;
            left: -7.5px;
            top: 5px;
        }
        
        .timeline-date {
            font-weight: bold;
            color: #667eea;
        }
        
        code {
            background: #f4f4f4;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
        }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔍 OSINT Reconnaissance Report</h1>
            <div class="subtitle">Target: <strong>{{ target }}</strong></div>
            <div class="subtitle">Generated: {{ generated_at }}</div>
        </header>
        
        <!-- Executive Summary -->
        <div class="section">
            <h2>📊 Executive Summary</h2>
            <p><strong>Risk Level:</strong> 
                <span class="risk-badge risk-{{ summary.risk_level|lower }}">{{ summary.risk_level }}</span>
                (Score: {{ summary.risk_score }}/100)
            </p>
            
            {% if summary.risk_factors %}
            <h3>Risk Factors:</h3>
            <ul>
                {% for factor in summary.risk_factors %}
                <li>{{ factor }}</li>
                {% endfor %}
            </ul>
            {% endif %}
            
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-label">Subdomains</div>
                    <div class="stat-value">{{ summary.total_subdomains }}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">IP Addresses</div>
                    <div class="stat-value">{{ summary.total_ips }}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Emails Found</div>
                    <div class="stat-value">{{ summary.total_emails }}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Breached Emails</div>
                    <div class="stat-value">{{ summary.breached_emails }}</div>
                </div>
            </div>
        </div>
        
        <!-- Visualizations -->
        {% if visualizations %}
        <div class="section">
            <h2>📈 Visualizations</h2>
            {% if visualizations.risk_dashboard %}
            <div class="visualization">
                <h3>Risk Dashboard</h3>
                <img src="{{ visualizations.risk_dashboard }}" alt="Risk Dashboard">
            </div>
            {% endif %}
            
            {% if visualizations.relationship_graph %}
            <div class="visualization">
                <h3>Relationship Graph</h3>
                <img src="{{ visualizations.relationship_graph }}" alt="Relationship Graph">
            </div>
            {% endif %}
            
            {% if visualizations.timeline %}
            <div class="visualization">
                <h3>Timeline</h3>
                <img src="{{ visualizations.timeline }}" alt="Timeline">
            </div>
            {% endif %}
        </div>
        {% endif %}
        
        <!-- Infrastructure -->
        <div class="section">
            <h2>🏗️ Infrastructure</h2>
            
            {% if infrastructure.ipv4_addresses %}
            <h3>IPv4 Addresses</h3>
            <ul>
                {% for ip in infrastructure.ipv4_addresses %}
                <li><code>{{ ip }}</code></li>
                {% endfor %}
            </ul>
            {% endif %}
            
            {% if infrastructure.subdomains %}
            <h3>Discovered Subdomains ({{ infrastructure.subdomains|length }})</h3>
            <table>
                <tr>
                    <th>Subdomain</th>
                    <th>IP Addresses</th>
                </tr>
                {% for subdomain in infrastructure.subdomains[:50] %}
                <tr>
                    <td><code>{{ subdomain.subdomain }}</code></td>
                    <td>{{ subdomain.ips|join(', ') if subdomain.ips else 'N/A' }}</td>
                </tr>
                {% endfor %}
            </table>
            {% if infrastructure.subdomains|length > 50 %}
            <p><em>Showing first 50 of {{ infrastructure.subdomains|length }} subdomains</em></p>
            {% endif %}
            {% endif %}
        </div>
        
        <!-- People & Emails -->
        {% if people.emails %}
        <div class="section">
            <h2>👥 People & Email Addresses</h2>
            <table>
                <tr>
                    <th>Email</th>
                    <th>Name</th>
                    <th>Source</th>
                </tr>
                {% for email in people.emails %}
                <tr>
                    <td><code>{{ email.email }}</code></td>
                    <td>{{ email.name or 'N/A' }}</td>
                    <td>{{ email.source }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
        {% endif %}
        
        <!-- Security & Breaches -->
        {% if security.unique_breaches %}
        <div class="section">
            <h2>🔒 Security & Data Breaches</h2>
            <p><strong>Total Breaches:</strong> {{ security.total_breaches }}</p>
            <p><strong>Breached Emails:</strong> {{ security.breached_count }}</p>
            
            <h3>Breach Details</h3>
            {% for breach in security.unique_breaches %}
            <div class="breach-item {% if not breach.is_verified %}breach-critical{% endif %}">
                <h4>{{ breach.title or breach.name }}</h4>
                <p><strong>Date:</strong> {{ breach.breach_date }}</p>
                <p><strong>Domain:</strong> {{ breach.domain }}</p>
                <p><strong>Compromised Accounts:</strong> {{ breach.pwn_count|default('Unknown') }}</p>
                <p><strong>Exposed Data:</strong> {{ breach.data_classes|join(', ') }}</p>
                {% if breach.description %}
                <p>{{ breach.description|striptags }}</p>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        <!-- Timeline -->
        {% if timeline %}
        <div class="section">
            <h2>📅 Timeline</h2>
            {% for item in timeline %}
            <div class="timeline-item">
                <div class="timeline-date">{{ item.date }}</div>
                <div>{{ item.event }}</div>
                <div><small>Source: {{ item.source }}</small></div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        <div class="footer">
            <p>Generated by OSINT Reconnaissance Framework</p>
            <p><strong>⚠️ This report contains sensitive information. Handle with care.</strong></p>
        </div>
    </div>
</body>
</html>
        """
        
        template_obj = Template(template)
        
        return template_obj.render(
            target=profile.get('target'),
            generated_at=profile.get('generated_at'),
            summary=profile.get('summary', {}),
            infrastructure=profile.get('infrastructure', {}),
            people=profile.get('people', {}),
            security=profile.get('security', {}),
            timeline=profile.get('timeline', []),
            visualizations=visualizations or {}
        )
    
    def generate_json_report(self, profile: Dict[str, Any], 
                            output_file: str = None) -> str:
        """
        Generate JSON report
        
        Args:
            profile: Target profile
            output_file: Output filename
            
        Returns:
            Path to JSON file
        """
        logger.info("Generating JSON report")
        
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"osint_report_{profile.get('target')}_{timestamp}.json"
        
        try:
            output_path = self.output_dir / output_file
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(profile, f, indent=2, default=str)
            
            logger.info(f"JSON report generated: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to generate JSON report: {str(e)}")
            return ""
    
    def generate_csv_report(self, profile: Dict[str, Any], 
                           output_file: str = None) -> str:
        """
        Generate CSV report (simplified data)
        
        Args:
            profile: Target profile
            output_file: Output filename
            
        Returns:
            Path to CSV file
        """
        logger.info("Generating CSV report")
        
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"osint_report_{profile.get('target')}_{timestamp}.csv"
        
        try:
            output_path = self.output_dir / output_file
            
            with open(output_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # Write summary
                writer.writerow(['OSINT Report Summary'])
                writer.writerow(['Target', profile.get('target')])
                writer.writerow(['Generated', profile.get('generated_at')])
                writer.writerow([])
                
                summary = profile.get('summary', {})
                writer.writerow(['Risk Level', summary.get('risk_level')])
                writer.writerow(['Risk Score', summary.get('risk_score')])
                writer.writerow([])
                
                # Write emails
                writer.writerow(['Email Addresses'])
                writer.writerow(['Email', 'Name', 'Source'])
                for email in profile.get('people', {}).get('emails', []):
                    writer.writerow([
                        email.get('email'),
                        email.get('name', ''),
                        email.get('source', '')
                    ])
                writer.writerow([])
                
                # Write subdomains
                writer.writerow(['Subdomains'])
                writer.writerow(['Subdomain', 'IP Addresses'])
                for subdomain in profile.get('infrastructure', {}).get('subdomains', []):
                    writer.writerow([
                        subdomain.get('subdomain'),
                        ', '.join(subdomain.get('ips', []))
                    ])
            
            logger.info(f"CSV report generated: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to generate CSV report: {str(e)}")
            return ""


def test_reporter():
    """Test reporter functionality"""
    reporter = Reporter()
    
    # Sample profile
    profile = {
        "target": "example.com",
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "risk_score": 65,
            "risk_level": "High",
            "total_subdomains": 25,
            "total_ips": 5,
            "total_emails": 10,
            "breached_emails": 2,
        },
        "infrastructure": {
            "ipv4_addresses": ["192.0.2.1"],
            "subdomains": [
                {"subdomain": "www.example.com", "ips": ["192.0.2.1"]},
            ]
        },
        "people": {
            "emails": [
                {"email": "user@example.com", "name": "John Doe", "source": "GitHub"}
            ]
        },
        "security": {
            "total_breaches": 2,
            "breached_count": 2,
            "unique_breaches": []
        },
        "timeline": []
    }
    
    reporter.generate_html_report(profile)
    reporter.generate_json_report(profile)
    print("Reports generated")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_reporter()
