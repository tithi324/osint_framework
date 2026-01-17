# OSINT Reconnaissance Framework

A comprehensive Open Source Intelligence (OSINT) framework that aggregates publicly available information from multiple sources for penetration testing and threat analysis.

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## 🎯 Features

### Core Capabilities

- **WHOIS Intelligence**: Domain and IP registration information, registrant details, nameservers
- **DNS Reconnaissance**: Multi-record queries (A, AAAA, MX, TXT, NS, CNAME, SOA), subdomain enumeration, zone transfer attempts
- **Social Media Intelligence**: GitHub repository/user/code search, email extraction, organizational mapping
- **Breach Database Integration**: HaveIBeenPwned API integration, compromised credential detection, paste monitoring
- **Search Engine Reconnaissance**: Shodan API, Google Custom Search, Wayback Machine, Certificate Transparency logs
- **Data Profiling**: Automated correlation, entity linking, infrastructure mapping, timeline generation
- **Visualization**: Relationship graphs, risk dashboards, timeline charts
- **Comprehensive Reporting**: HTML, JSON, and CSV exports with professional formatting

## 📋 Requirements

- Python 3.8 or higher
- Internet connection
- API keys (optional, but recommended for full functionality):
  - HaveIBeenPwned API key
  - Shodan API key
  - GitHub Personal Access Token
  - Google Custom Search API credentials

## 🚀 Installation

### 1. Clone or Download

```bash
cd recon_tool
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure API Keys

Copy the example environment file:

```bash
copy .env.example .env
```

Edit `.env` and add your API keys:

```env
HIBP_API_KEY=your_haveibeenpwned_api_key
SHODAN_API_KEY=your_shodan_api_key
GITHUB_TOKEN=your_github_token
GOOGLE_API_KEY=your_google_api_key
GOOGLE_SEARCH_ENGINE_ID=your_search_engine_id
```

**Where to get API keys:**

- **HaveIBeenPwned**: https://haveibeenpwned.com/API/Key
- **Shodan**: https://account.shodan.io/
- **GitHub**: https://github.com/settings/tokens (create with `repo` and `user` scopes)
- **Google Custom Search**: https://developers.google.com/custom-search

### 4. Configure Settings (Optional)

Edit `config.yaml` to customize module settings, output formats, and logging preferences.

## 💻 Usage

### Basic Usage

Run full reconnaissance on a target:

```bash
python osint_framework.py --target example.com --all-modules
```

### Specific Modules

Run only WHOIS and DNS reconnaissance:

```bash
python osint_framework.py --target example.com --modules whois dns
```

### Custom Output Name

Specify custom output file names:

```bash
python osint_framework.py --target example.com --output my_company_report
```

### Available Modules

- `whois` - Domain and IP WHOIS lookups
- `dns` - DNS records and subdomain enumeration
- `social` - Social media and GitHub intelligence
- `breach` - Data breach checking
- `search` - Search engines and web archives

### Command-Line Options

```
usage: osint_framework.py [-h] --target TARGET [--modules {whois,dns,social,breach,search} ...]
                          [--all-modules] [--output OUTPUT] [--config CONFIG] [--no-report]

Options:
  -t, --target TARGET          Target domain or organization (required)
  -m, --modules [MODULES ...]  Specific modules to run
  -a, --all-modules            Run all available modules
  -o, --output OUTPUT          Output file base name
  -c, --config CONFIG          Configuration file path
  --no-report                  Skip report generation
```

## 📊 Output

The framework generates multiple output formats:

### HTML Report
Professional, interactive HTML report with:
- Executive summary with risk assessment
- Visual dashboards and graphs
- Detailed findings organized by category
- Timeline of events
- Breach information

### JSON Report
Complete raw data in JSON format for:
- Integration with other tools
- Custom analysis
- Data archival

### CSV Report
Simplified tabular data for:
- Spreadsheet analysis
- Quick review
- Data import

### Visualizations
- **Relationship Graph**: Network diagram showing connections between entities
- **Risk Dashboard**: Visual risk assessment with statistics
- **Timeline Chart**: Chronological view of discovered events

## 🔒 Legal and Ethical Considerations

> **⚠️ IMPORTANT**: This tool is designed for legitimate security research and authorized penetration testing only.

### Legal Guidelines

- **Only use on targets you have explicit permission to investigate**
- Respect privacy laws and regulations (GDPR, CCPA, etc.)
- Comply with API terms of service
- Some activities may be illegal without authorization
- Always obtain written permission before conducting reconnaissance

### Ethical Use

- Use for defensive security purposes only
- Do not use for harassment, stalking, or malicious purposes
- Respect rate limits and API quotas
- Handle discovered information responsibly
- Report vulnerabilities through responsible disclosure

### Limitations

- Information availability varies by target
- Some data may be outdated or inaccurate
- Privacy-protected domains provide limited information
- API rate limits may restrict data collection
- Social media scraping may violate platform ToS

## 🛠️ Project Structure

```
recon_tool/
├── osint_framework.py      # Main application entry point
├── config.yaml             # Configuration file
├── requirements.txt        # Python dependencies
├── .env.example           # Environment variables template
├── modules/               # Reconnaissance modules
│   ├── whois_recon.py    # WHOIS intelligence
│   ├── dns_recon.py      # DNS reconnaissance
│   ├── social_intel.py   # Social media intelligence
│   ├── breach_checker.py # Breach database integration
│   ├── search_recon.py   # Search engine reconnaissance
│   ├── profiler.py       # Data profiling and correlation
│   ├── visualizer.py     # Visualization generation
│   └── reporter.py       # Report generation
├── utils/                 # Utility functions
│   ├── logger.py         # Logging utilities
│   └── helpers.py        # Helper functions
├── data/                  # Data files
│   ├── subdomains.txt    # Subdomain wordlist
│   └── email_patterns.txt # Email pattern templates
├── reports/               # Generated reports (created automatically)
└── logs/                  # Log files (created automatically)
```

## 🔧 Configuration

### Module Settings

Enable/disable modules and configure their behavior in `config.yaml`:

```yaml
modules:
  whois:
    enabled: true
    timeout: 10
  
  dns:
    enabled: true
    subdomain_wordlist: "data/subdomains.txt"
    max_subdomains: 100
  
  breach_checker:
    enabled: true
    check_pastes: true
```

### Output Settings

Configure report formats and output directory:

```yaml
output:
  directory: "reports"
  formats:
    - "html"
    - "json"
    - "csv"
  include_raw_data: true
```

## 📚 Comparison with Other Tools

| Feature | OSINT Framework | Maltego | SpiderFoot | TheHarvester |
|---------|----------------|---------|------------|--------------|
| Open Source | ✅ | ❌ | ✅ | ✅ |
| WHOIS | ✅ | ✅ | ✅ | ✅ |
| DNS Recon | ✅ | ✅ | ✅ | ✅ |
| Breach Checking | ✅ | ❌ | ✅ | ❌ |
| Shodan Integration | ✅ | ✅ | ✅ | ✅ |
| HTML Reports | ✅ | ✅ | ✅ | ❌ |
| Visualizations | ✅ | ✅ | ✅ | ❌ |
| Easy Setup | ✅ | ❌ | ✅ | ✅ |

## 🤝 Contributing

Contributions are welcome! Areas for improvement:

- Additional data sources and APIs
- Enhanced visualization options
- Machine learning for pattern detection
- Automated threat scoring
- Additional export formats

## 📝 License

This project is provided for educational and authorized security testing purposes only.

## ⚠️ Disclaimer

This tool is provided "as is" without warranty of any kind. The authors are not responsible for any misuse or damage caused by this tool. Users are responsible for complying with all applicable laws and regulations.

## 🙏 Acknowledgments

This framework integrates with and relies on several excellent services:

- [HaveIBeenPwned](https://haveibeenpwned.com/) - Breach database
- [Shodan](https://www.shodan.io/) - Internet-connected device search
- [GitHub](https://github.com/) - Code repository hosting
- [Internet Archive](https://archive.org/) - Wayback Machine
- [crt.sh](https://crt.sh/) - Certificate Transparency logs

## 📧 Contact

For questions, issues, or suggestions, please open an issue on the project repository.

---

**Remember**: With great power comes great responsibility. Use this tool ethically and legally.
