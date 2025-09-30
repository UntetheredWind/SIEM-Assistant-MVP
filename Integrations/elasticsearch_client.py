import os
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from elasticsearch.exceptions import ConnectionError, RequestError, NotFoundError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SimpleElasticsearchClient:
    """Enhanced Elasticsearch client for SIEM Assistant with advanced analytics"""
    
    def __init__(self, host: str = "http://localhost:9200"):
        """Initialize simple Elasticsearch client"""
        try:
            self.client = Elasticsearch(host)
            self.connected = self.client.ping()
            if self.connected:
                logger.info("[SUCCESS] Connected to Elasticsearch")
                # Get cluster info for logging
                cluster_info = self.client.info()
                logger.info(f"[INFO] Cluster: {cluster_info['cluster_name']}, Version: {cluster_info['version']['number']}")
            else:
                logger.error("[ERROR] Failed to connect to Elasticsearch")
        except Exception as e:
            logger.error(f"[ERROR] Elasticsearch connection error: {e}")
            self.connected = False
            self.client = None
    
    def test_connection(self) -> bool:
        """Test if Elasticsearch is available"""
        try:
            return self.client.ping() if self.client else False
        except:
            return False
    
    def get_available_indices(self) -> List[str]:
        """Get list of available indices for security analysis"""
        try:
            if not self.connected:
                return []
            
            indices = self.client.cat.indices(format="json")
            # Filter for security-relevant indices
            security_patterns = [
                "security-events", "kibana_sample_data_logs", "winlogbeat",
                "auditbeat", "filebeat", "packetbeat", "siem-demo"
            ]
            
            available = []
            for index in indices:
                index_name = index['index']
                if any(pattern in index_name for pattern in security_patterns):
                    available.append(index_name)
            
            return available
            
        except Exception as e:
            logger.error(f"[ERROR] Failed to get indices: {e}")
            return []
    
    def execute_security_query(self, query_text: str, index: str = None) -> Dict[str, Any]:
        """Execute security query against available indices"""
        try:
            if not self.connected:
                return {"success": False, "error": "Not connected to Elasticsearch", "results": []}
            
            # Determine target index
            if not index:
                available_indices = self.get_available_indices()
                if "security-events-sample" in [idx.replace('-', '-') for idx in available_indices]:
                    index = "security-events-sample"
                elif "kibana_sample_data_logs" in available_indices:
                    index = "kibana_sample_data_logs"
                else:
                    # Try to find any available index
                    all_indices = [idx['index'] for idx in self.client.cat.indices(format="json")]
                    security_indices = [idx for idx in all_indices if any(pattern in idx for pattern in ["security", "log", "event"])]
                    if security_indices:
                        index = security_indices[0]
                    else:
                        return {"success": False, "error": "No suitable security indices found", "results": []}
            
            # Convert query text to Elasticsearch DSL
            es_query = self._text_to_query(query_text, index)
            
            # Execute search
            result = self.client.search(
                index=index,
                body=es_query,
                size=20
            )
            
            return {
                "success": True,
                "total_hits": result['hits']['total']['value'],
                "results": [hit['_source'] for hit in result['hits']['hits']],
                "took": result.get('took', 0),
                "index_used": index,
                "query_type": self._get_query_type(query_text)
            }
            
        except NotFoundError:
            return {
                "success": False, 
                "error": f"Index '{index}' not found. Available indices: {self.get_available_indices()}", 
                "results": []
            }
        except Exception as e:
            return {"success": False, "error": str(e), "results": []}
    
    def _text_to_query(self, query_text: str, index: str) -> Dict[str, Any]:
        """Convert natural language to Elasticsearch query with index-specific optimizations"""
        query_lower = query_text.lower()
        
        # Detect index type and adapt query accordingly
        if "kibana_sample_data_logs" in index:
            return self._build_kibana_logs_query(query_lower)
        else:
            return self._build_security_events_query(query_lower)
    
    def _build_security_events_query(self, query_lower: str) -> Dict[str, Any]:
        """Build query for security-events-sample index"""
        # Failed login queries
        if "failed login" in query_lower or "login fail" in query_lower:
            return {
                "query": {"match": {"action": "login_failed"}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        
        # Critical severity queries
        elif "critical" in query_lower and ("severity" in query_lower or "event" in query_lower):
            return {
                "query": {"match": {"severity": "critical"}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        
        # High severity queries
        elif "high" in query_lower and ("severity" in query_lower or "event" in query_lower):
            return {
                "query": {"match": {"severity": "high"}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        
        # Authentication events
        elif "authentication" in query_lower or "auth" in query_lower:
            return {
                "query": {"match": {"event_type": "authentication"}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        
        # Network events
        elif "network" in query_lower or "scan" in query_lower:
            return {
                "query": {"match": {"event_type": "network"}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        
        # Default: return all recent events
        else:
            return {
                "query": {"match_all": {}},
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
    
    def _build_kibana_logs_query(self, query_lower: str) -> Dict[str, Any]:
        """Build query for Kibana sample web logs"""
        # Error/failure queries
        if "error" in query_lower or "fail" in query_lower or "404" in query_lower:
            return {
                "query": {
                    "bool": {
                        "should": [
                            {"range": {"response": {"gte": 400}}},
                            {"match": {"message": "error"}},
                            {"match": {"message": "fail"}}
                        ]
                    }
                },
                "sort": [{"timestamp": {"order": "desc"}}]
            }
        
        # Security-related queries
        elif "attack" in query_lower or "suspicious" in query_lower or "security" in query_lower:
            return {
                "query": {
                    "bool": {
                        "should": [
                            {"range": {"response": {"gte": 400}}},
                            {"wildcard": {"request": "*admin*"}},
                            {"wildcard": {"request": "*login*"}},
                            {"wildcard": {"request": "*sql*"}},
                            {"range": {"bytes": {"gte": 10000}}}
                        ]
                    }
                },
                "sort": [{"timestamp": {"order": "desc"}}]
            }
        
        # High traffic/unusual activity
        elif "traffic" in query_lower or "unusual" in query_lower or "top" in query_lower:
            return {
                "query": {"match_all": {}},
                "sort": [{"bytes": {"order": "desc"}}],
                "aggs": {
                    "top_ips": {
                        "terms": {"field": "clientip.keyword", "size": 10}
                    },
                    "top_requests": {
                        "terms": {"field": "request.keyword", "size": 10}
                    }
                }
            }
        
        # Default: return recent logs
        else:
            return {
                "query": {"match_all": {}},
                "sort": [{"timestamp": {"order": "desc"}}]
            }
    
    def _get_query_type(self, query_text: str) -> str:
        """Determine the type of security query"""
        query_lower = query_text.lower()
        
        if any(term in query_lower for term in ["failed", "login", "auth"]):
            return "authentication_analysis"
        elif any(term in query_lower for term in ["critical", "high", "severity"]):
            return "severity_analysis"
        elif any(term in query_lower for term in ["network", "scan", "traffic"]):
            return "network_analysis"
        elif any(term in query_lower for term in ["error", "fail", "404"]):
            return "error_analysis"
        elif any(term in query_lower for term in ["threat", "intelligence", "attack"]):
            return "threat_intelligence"
        else:
            return "general_search"
    
    def get_threat_intelligence_summary(self, index: str = None) -> Dict[str, Any]:
        """Get comprehensive threat intelligence summary"""
        try:
            if not self.connected:
                return {"success": False, "error": "Not connected"}
            
            # Use available index if not specified
            if not index:
                available = self.get_available_indices()
                index = available[0] if available else "security-events-sample"
            
            # Build aggregation query based on index type
            if "kibana_sample_data_logs" in index:
                threat_query = {
                    "size": 0,
                    "aggs": {
                        "response_codes": {
                            "terms": {"field": "response", "size": 10}
                        },
                        "top_ips": {
                            "terms": {"field": "clientip.keyword", "size": 10}
                        },
                        "request_patterns": {
                            "terms": {"field": "request.keyword", "size": 10}
                        },
                        "hourly_activity": {
                            "date_histogram": {
                                "field": "timestamp",
                                "calendar_interval": "1h"
                            }
                        },
                        "suspicious_activity": {
                            "filter": {"range": {"response": {"gte": 400}}},
                            "aggs": {
                                "by_ip": {
                                    "terms": {"field": "clientip.keyword", "size": 5}
                                }
                            }
                        }
                    }
                }
            else:
                # Standard security events aggregation
                threat_query = {
                    "size": 0,
                    "aggs": {
                        "threat_landscape": {
                            "terms": {"field": "event_type.keyword", "size": 10}
                        },
                        "severity_distribution": {
                            "terms": {"field": "severity.keyword", "size": 10}
                        },
                        "top_attackers": {
                            "terms": {"field": "source_ip.keyword", "size": 10}
                        },
                        "attack_timeline": {
                            "date_histogram": {
                                "field": "@timestamp",
                                "calendar_interval": "1h"
                            }
                        },
                        "failed_authentications": {
                            "filter": {"match": {"action": "login_failed"}},
                            "aggs": {
                                "by_user": {
                                    "terms": {"field": "username.keyword", "size": 5}
                                },
                                "by_ip": {
                                    "terms": {"field": "source_ip.keyword", "size": 5}
                                }
                            }
                        }
                    }
                }
            
            result = self.client.search(index=index, body=threat_query)
            
            return {
                "success": True,
                "index_analyzed": index,
                "threat_intelligence": result['aggregations'],
                "total_events": result['hits']['total']['value']
            }
            
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def search_by_mitre_attack(self, technique: str) -> Dict[str, Any]:
        """Search for events related to MITRE ATT&CK techniques"""
        try:
            # MITRE ATT&CK technique mappings
            mitre_mapping = {
                "t1110": {
                    "name": "Brute Force",
                    "description": "Password guessing attacks",
                    "query": {"match": {"action": "login_failed"}},
                    "tactic": "Credential Access"
                },
                "t1078": {
                    "name": "Valid Accounts", 
                    "description": "Use of legitimate accounts",
                    "query": {"match": {"event_type": "authentication"}},
                    "tactic": "Defense Evasion"
                },
                "t1046": {
                    "name": "Network Service Scanning",
                    "description": "Network reconnaissance",
                    "query": {"match": {"action": "network_scan"}},
                    "tactic": "Discovery"
                },
                "t1059": {
                    "name": "Command and Scripting Interpreter",
                    "description": "Malicious script execution",
                    "query": {"match": {"event_type": "malware"}},
                    "tactic": "Execution"
                },
                "t1190": {
                    "name": "Exploit Public-Facing Application",
                    "description": "Web application attacks",
                    "query": {"range": {"response": {"gte": 400}}},
                    "tactic": "Initial Access"
                }
            }
            
            technique_lower = technique.lower()
            if technique_lower not in mitre_mapping:
                return {
                    "success": False, 
                    "error": f"MITRE technique {technique} not supported. Available: {list(mitre_mapping.keys())}"
                }
            
            mapping = mitre_mapping[technique_lower]
            
            # Determine best index for the query
            available_indices = self.get_available_indices()
            if technique_lower == "t1190" and "kibana_sample_data_logs" in available_indices:
                index = "kibana_sample_data_logs"
            else:
                index = "security-events-sample" if "security-events-sample" in [idx.replace('-', '-') for idx in available_indices] else available_indices[0] if available_indices else "security-events-sample"
            
            query = {
                "query": mapping["query"],
                "sort": [{"@timestamp" if "security-events" in index else "timestamp": {"order": "desc"}}]
            }
            
            result = self.client.search(index=index, body=query, size=20)
            
            return {
                "success": True,
                "mitre_technique": technique.upper(),
                "technique_name": mapping["name"],
                "description": mapping["description"],
                "tactic": mapping["tactic"],
                "total_hits": result['hits']['total']['value'],
                "results": [hit['_source'] for hit in result['hits']['hits']],
                "index_searched": index
            }
            
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def get_security_summary(self) -> Dict[str, Any]:
        """Get comprehensive security events summary across all indices"""
        try:
            if not self.connected:
                return {"success": False, "error": "Not connected"}
            
            available_indices = self.get_available_indices()
            if not available_indices:
                return {"success": False, "error": "No security indices available"}
            
            summaries = {}
            
            for index in available_indices:
                try:
                    # Get basic stats
                    doc_count = self.count_documents(index)
                    
                    # Get recent activity
                    recent_query = {
                        "query": {
                            "range": {
                                "@timestamp" if "security-events" in index else "timestamp": {
                                    "gte": "now-24h"
                                }
                            }
                        },
                        "size": 0
                    }
                    
                    recent_result = self.client.search(index=index, body=recent_query)
                    recent_count = recent_result['hits']['total']['value']
                    
                    summaries[index] = {
                        "total_documents": doc_count,
                        "recent_24h": recent_count,
                        "status": "active" if recent_count > 0 else "inactive"
                    }
                    
                except Exception as e:
                    summaries[index] = {"error": str(e), "status": "error"}
            
            return {
                "success": True,
                "indices_summary": summaries,
                "total_indices": len(available_indices)
            }
            
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def count_documents(self, index: str) -> int:
        """Count total documents in an index"""
        try:
            if not self.connected:
                return 0
            result = self.client.count(index=index)
            return result['count']
        except Exception as e:
            logger.error(f"Failed to count documents in {index}: {e}")
            return 0
    
    def get_index_info(self) -> Dict[str, Any]:
        """Get comprehensive information about available indices"""
        try:
            if not self.connected:
                return {"success": False, "error": "Not connected"}
            
            indices = self.client.cat.indices(format="json")
            security_indices = []
            
            for index in indices:
                index_name = index['index']
                # Focus on security-relevant indices
                if any(pattern in index_name for pattern in ["security", "log", "event", "beat", "kibana_sample"]):
                    security_indices.append({
                        "name": index_name,
                        "docs_count": int(index.get('docs.count', 0)),
                        "store_size": index.get('store.size', '0b'),
                        "health": index.get('health', 'unknown'),
                        "status": index.get('status', 'unknown')
                    })
            
            return {"success": True, "indices": security_indices}
            
        except Exception as e:
            return {"success": False, "error": str(e)}
