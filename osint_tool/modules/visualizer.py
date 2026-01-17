"""
Visualization Module
Creates visual representations of reconnaissance data
"""

import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend
import matplotlib.pyplot as plt
import networkx as nx
from typing import Dict, List, Any, Optional
from pathlib import Path
import json
from utils.logger import get_logger

logger = get_logger()


class Visualizer:
    """Create visualizations for OSINT data"""
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def create_relationship_graph(self, profile: Dict[str, Any], 
                                 output_file: str = "relationship_graph.png") -> str:
        """
        Create network graph showing relationships between entities
        
        Args:
            profile: Target profile with relationships
            output_file: Output filename
            
        Returns:
            Path to generated image
        """
        logger.info("Creating relationship graph")
        
        try:
            # Create directed graph
            G = nx.DiGraph()
            
            # Add target node
            target = profile.get("target")
            G.add_node(target, node_type="target")
            
            # Add relationships
            relationships = profile.get("relationships", [])
            
            for rel in relationships:
                source = rel.get("source")
                dest = rel.get("target")
                rel_type = rel.get("type")
                category = rel.get("category", "other")
                
                if source and dest:
                    G.add_edge(source, dest, label=rel_type, category=category)
            
            # Create visualization
            plt.figure(figsize=(16, 12))
            
            # Use spring layout for better visualization
            pos = nx.spring_layout(G, k=2, iterations=50)
            
            # Define colors by category
            color_map = {
                "infrastructure": "#3498db",  # Blue
                "people": "#e74c3c",  # Red
                "security": "#f39c12",  # Orange
                "other": "#95a5a6"  # Gray
            }
            
            # Draw nodes by category
            for category, color in color_map.items():
                nodes = [node for node, data in G.nodes(data=True) 
                        if any(G[node][neighbor].get('category') == category 
                              for neighbor in G.neighbors(node)) or
                        any(G[pred][node].get('category') == category 
                           for pred in G.predecessors(node))]
                
                if nodes:
                    nx.draw_networkx_nodes(G, pos, nodelist=nodes, 
                                          node_color=color, node_size=500, 
                                          alpha=0.8, label=category.capitalize())
            
            # Draw target node differently
            nx.draw_networkx_nodes(G, pos, nodelist=[target], 
                                  node_color='#2ecc71', node_size=1000, 
                                  alpha=1.0, label='Target')
            
            # Draw edges
            nx.draw_networkx_edges(G, pos, edge_color='gray', 
                                  arrows=True, arrowsize=10, alpha=0.5)
            
            # Draw labels (limit to avoid clutter)
            if len(G.nodes()) < 50:
                nx.draw_networkx_labels(G, pos, font_size=8)
            
            plt.title(f"Relationship Graph: {target}", fontsize=16, fontweight='bold')
            plt.legend(loc='upper left')
            plt.axis('off')
            plt.tight_layout()
            
            # Save
            output_path = self.output_dir / output_file
            plt.savefig(output_path, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Relationship graph saved to: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to create relationship graph: {str(e)}")
            return ""
    
    def create_timeline_chart(self, profile: Dict[str, Any], 
                             output_file: str = "timeline.png") -> str:
        """
        Create timeline visualization
        
        Args:
            profile: Target profile with timeline
            output_file: Output filename
            
        Returns:
            Path to generated image
        """
        logger.info("Creating timeline chart")
        
        try:
            timeline = profile.get("timeline", [])
            
            if not timeline:
                logger.warning("No timeline data available")
                return ""
            
            # Sort by date
            timeline.sort(key=lambda x: x.get('date', ''))
            
            # Prepare data
            dates = [item.get('date', '')[:10] for item in timeline]  # YYYY-MM-DD
            events = [item.get('event', '') for item in timeline]
            
            # Create figure
            fig, ax = plt.subplots(figsize=(14, max(8, len(timeline) * 0.5)))
            
            # Plot events
            y_positions = range(len(timeline))
            colors = ['#e74c3c' if item.get('severity') == 'high' else '#3498db' 
                     for item in timeline]
            
            ax.scatter(dates, y_positions, c=colors, s=100, alpha=0.7, zorder=2)
            
            # Add event labels
            for i, (date, event) in enumerate(zip(dates, events)):
                ax.text(date, i, f"  {event}", va='center', ha='left', fontsize=9)
            
            ax.set_yticks(y_positions)
            ax.set_yticklabels([])
            ax.set_xlabel('Date', fontsize=12)
            ax.set_title(f"Timeline: {profile.get('target')}", fontsize=16, fontweight='bold')
            ax.grid(True, alpha=0.3)
            
            plt.xticks(rotation=45, ha='right')
            plt.tight_layout()
            
            # Save
            output_path = self.output_dir / output_file
            plt.savefig(output_path, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Timeline chart saved to: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to create timeline chart: {str(e)}")
            return ""
    
    def create_risk_dashboard(self, profile: Dict[str, Any], 
                             output_file: str = "risk_dashboard.png") -> str:
        """
        Create risk assessment dashboard
        
        Args:
            profile: Target profile with summary
            output_file: Output filename
            
        Returns:
            Path to generated image
        """
        logger.info("Creating risk dashboard")
        
        try:
            summary = profile.get("summary", {})
            
            # Create figure with subplots
            fig = plt.figure(figsize=(14, 10))
            gs = fig.add_gridspec(3, 2, hspace=0.3, wspace=0.3)
            
            # Risk score gauge
            ax1 = fig.add_subplot(gs[0, :])
            risk_score = summary.get("risk_score", 0)
            risk_level = summary.get("risk_level", "Unknown")
            
            # Color based on risk level
            risk_color = {
                "Low": "#2ecc71",
                "Medium": "#f39c12",
                "High": "#e67e22",
                "Critical": "#e74c3c"
            }.get(risk_level, "#95a5a6")
            
            ax1.barh([0], [risk_score], color=risk_color, height=0.5)
            ax1.set_xlim(0, 100)
            ax1.set_ylim(-0.5, 0.5)
            ax1.set_xlabel('Risk Score', fontsize=12)
            ax1.set_title(f"Overall Risk Assessment: {risk_level} ({risk_score}/100)", 
                         fontsize=14, fontweight='bold')
            ax1.set_yticks([])
            
            # Statistics
            stats = [
                ("Subdomains", summary.get("total_subdomains", 0)),
                ("IP Addresses", summary.get("total_ips", 0)),
                ("Emails Found", summary.get("total_emails", 0)),
                ("GitHub Users", summary.get("total_github_users", 0)),
                ("Breached Emails", summary.get("breached_emails", 0)),
                ("Exposed Services", summary.get("exposed_services", 0)),
            ]
            
            # Create bar charts for statistics
            for idx, (label, value) in enumerate(stats):
                row = 1 + idx // 2
                col = idx % 2
                ax = fig.add_subplot(gs[row, col])
                
                ax.bar([label], [value], color='#3498db', alpha=0.7)
                ax.set_ylabel('Count', fontsize=10)
                ax.set_title(label, fontsize=11, fontweight='bold')
                ax.text(0, value, str(value), ha='center', va='bottom', fontsize=12, fontweight='bold')
            
            plt.suptitle(f"Risk Dashboard: {profile.get('target')}", 
                        fontsize=16, fontweight='bold', y=0.98)
            
            # Save
            output_path = self.output_dir / output_file
            plt.savefig(output_path, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Risk dashboard saved to: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to create risk dashboard: {str(e)}")
            return ""
    
    def export_graph_data(self, profile: Dict[str, Any], 
                         output_file: str = "graph_data.json") -> str:
        """
        Export graph data in JSON format for external tools
        
        Args:
            profile: Target profile
            output_file: Output filename
            
        Returns:
            Path to JSON file
        """
        logger.info("Exporting graph data")
        
        try:
            graph_data = {
                "nodes": [],
                "edges": []
            }
            
            # Add target node
            target = profile.get("target")
            graph_data["nodes"].append({
                "id": target,
                "label": target,
                "type": "target"
            })
            
            # Add nodes and edges from relationships
            node_ids = {target}
            
            for rel in profile.get("relationships", []):
                source = rel.get("source")
                dest = rel.get("target")
                
                # Add nodes
                if source not in node_ids:
                    graph_data["nodes"].append({
                        "id": source,
                        "label": source,
                        "type": rel.get("category", "other")
                    })
                    node_ids.add(source)
                
                if dest not in node_ids:
                    graph_data["nodes"].append({
                        "id": dest,
                        "label": dest,
                        "type": rel.get("category", "other")
                    })
                    node_ids.add(dest)
                
                # Add edge
                graph_data["edges"].append({
                    "source": source,
                    "target": dest,
                    "label": rel.get("type"),
                    "category": rel.get("category")
                })
            
            # Save
            output_path = self.output_dir / output_file
            with open(output_path, 'w') as f:
                json.dump(graph_data, f, indent=2)
            
            logger.info(f"Graph data exported to: {output_path}")
            return str(output_path)
            
        except Exception as e:
            logger.error(f"Failed to export graph data: {str(e)}")
            return ""


def test_visualizer():
    """Test visualizer functionality"""
    viz = Visualizer()
    
    # Sample profile
    profile = {
        "target": "example.com",
        "summary": {
            "risk_score": 65,
            "risk_level": "High",
            "total_subdomains": 25,
            "total_ips": 5,
            "total_emails": 10,
        },
        "relationships": [
            {"source": "example.com", "target": "192.0.2.1", "type": "resolves_to", "category": "infrastructure"},
            {"source": "user@example.com", "target": "example.com", "type": "works_for", "category": "people"},
        ],
        "timeline": [
            {"date": "2020-01-01", "event": "Domain registered", "source": "WHOIS"},
            {"date": "2022-06-15", "event": "Data breach", "source": "HIBP", "severity": "high"},
        ]
    }
    
    viz.create_risk_dashboard(profile)
    print("Visualizations created")


if __name__ == "__main__":
    from utils.logger import setup_logger
    setup_logger()
    test_visualizer()
