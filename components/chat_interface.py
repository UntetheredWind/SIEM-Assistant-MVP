import streamlit as st
import pandas as pd
import numpy as np
import altair as alt
from utils.gemini_client import GeminiClient
from utils.chat_manager import ChatManager
from datetime import datetime, timedelta

# Elasticsearch integration with proper error handling
ELASTICSEARCH_AVAILABLE = False
try:
    # Try different import paths (case sensitivity fix)
    try:
        from integrations.elasticsearch_client import SimpleElasticsearchClient
    except ImportError:
        from Integrations.elasticsearch_client import SimpleElasticsearchClient
    
    ELASTICSEARCH_AVAILABLE = True
    print("[SUCCESS] Elasticsearch integration loaded")
except ImportError as e:
    ELASTICSEARCH_AVAILABLE = False
    print(f"[ERROR] Elasticsearch integration not available: {e}")
    print("[INFO] Make sure 'elasticsearch' package is installed: pip install elasticsearch")
except Exception as e:
    ELASTICSEARCH_AVAILABLE = False
    print(f"[ERROR] Unexpected error loading Elasticsearch: {e}")

class SIEMChatInterface:
    def __init__(self):
        self.gemini_client = GeminiClient()
        self.chat_manager = ChatManager()
        
        # Initialize Elasticsearch client with proper error handling
        self.es_client = None
        if ELASTICSEARCH_AVAILABLE:
            try:
                self.es_client = SimpleElasticsearchClient()
                if self.es_client and self.es_client.test_connection():
                    print("[SUCCESS] Elasticsearch client initialized and connected")
                    # Get available indices info
                    indices_info = self.es_client.get_index_info()
                    if indices_info["success"]:
                        print(f"[INFO] Found {len(indices_info['indices'])} security-relevant indices")
                else:
                    print("[WARNING] Elasticsearch client created but connection failed")
            except Exception as e:
                print(f"[ERROR] Failed to initialize Elasticsearch client: {e}")
                self.es_client = None
        
        # init session keys for insight cards
        st.session_state.setdefault("insight_cards", None)
        st.session_state.setdefault("time_window_days", 7)

    def handle_elasticsearch_query(self, user_query: str) -> str:
        """Enhanced query handler with advanced capabilities"""
        # Check if Elasticsearch is available and connected
        if not ELASTICSEARCH_AVAILABLE or not self.es_client:
            return None
        
        if not self.es_client.test_connection():
            return "Cannot connect to Elasticsearch. Please ensure it's running at http://localhost:9200"
        
        query_lower = user_query.lower()
        
        # MITRE ATT&CK queries
        if "mitre" in query_lower or any(t in query_lower for t in ["t1110", "t1078", "t1046", "t1059", "t1190"]):
            # Extract technique ID
            import re
            technique_match = re.search(r't\d{4}', query_lower)
            if technique_match:
                technique = technique_match.group()
                result = self.es_client.search_by_mitre_attack(technique)
                
                if result["success"]:
                    response = f"**MITRE ATT&CK Analysis: {result['mitre_technique']}**\n\n"
                    response += f"**Technique:** {result['technique_name']}\n"
                    response += f"**Tactic:** {result['tactic']}\n" 
                    response += f"**Description:** {result['description']}\n"
                    response += f"**Index Searched:** {result['index_searched']}\n\n"
                    response += f"**Found {result['total_hits']} related security events:**\n\n"
                    
                    for i, event in enumerate(result["results"][:5], 1):
                        response += f"**Event {i}:**\n"
                        # Handle different index schemas
                        timestamp = event.get('@timestamp') or event.get('timestamp', 'N/A')
                        response += f"- Time: {timestamp}\n"
                        
                        if 'event_type' in event:  # Security events schema
                            response += f"- Type: {event.get('event_type', 'N/A')}\n"
                            response += f"- Severity: {event.get('severity', 'N/A')}\n"
                            response += f"- Source IP: {event.get('source_ip', 'N/A')}\n"
                            response += f"- Action: {event.get('action', 'N/A')}\n"
                            response += f"- User: {event.get('username', 'N/A')}\n"
                        elif 'clientip' in event:  # Kibana logs schema
                            response += f"- Client IP: {event.get('clientip', 'N/A')}\n"
                            response += f"- Response Code: {event.get('response', 'N/A')}\n"
                            response += f"- Request: {event.get('request', 'N/A')[:100]}...\n"
                            response += f"- Bytes: {event.get('bytes', 'N/A')}\n"
                        
                        response += "\n"
                    
                    response += f"\n**MITRE ATT&CK Mapping Complete**\n"
                    response += f"**Next Steps:** Review events for indicators of {result['tactic'].lower()} techniques"
                    
                    return response
                else:
                    return f"Error in MITRE analysis: {result['error']}"
            else:
                return "Please specify a MITRE technique ID (e.g., T1110, T1078, T1046, T1059, T1190)"
        
        # Threat Intelligence Summary
        elif "threat intelligence" in query_lower or "threat landscape" in query_lower or "threat summary" in query_lower:
            result = self.es_client.get_threat_intelligence_summary()
            
            if result["success"]:
                ti = result["threat_intelligence"]
                response = f"**Threat Intelligence Summary**\n"
                response += f"**Index Analyzed:** {result['index_analyzed']}\n"
                response += f"**Total Events:** {result['total_events']}\n\n"
                
                # Adapt response based on data source
                if "kibana_sample_data_logs" in result['index_analyzed']:
                    response += "**Web Security Analysis:**\n"
                    if 'response_codes' in ti:
                        response += "**HTTP Response Codes:**\n"
                        for resp in ti["response_codes"]["buckets"][:5]:
                            status = "SUSPICIOUS" if int(resp['key']) >= 400 else "NORMAL"
                            response += f"- {resp['key']}: {resp['doc_count']} requests ({status})\n"
                    
                    if 'top_ips' in ti:
                        response += "\n**Top Client IPs:**\n"
                        for ip in ti["top_ips"]["buckets"][:5]:
                            response += f"- {ip['key']}: {ip['doc_count']} requests\n"
                    
                    if 'suspicious_activity' in ti:
                        suspicious_count = ti["suspicious_activity"]["doc_count"]
                        response += f"\n**Suspicious Activity:** {suspicious_count} failed requests detected\n"
                        if 'by_ip' in ti["suspicious_activity"] and ti["suspicious_activity"]["by_ip"]["buckets"]:
                            response += "**Top Suspicious IPs:**\n"
                            for ip in ti["suspicious_activity"]["by_ip"]["buckets"]:
                                response += f"- {ip['key']}: {ip['doc_count']} failed requests\n"
                
                else:
                    # Security events analysis
                    if 'threat_landscape' in ti:
                        response += "**Threat Types:**\n"
                        for threat in ti["threat_landscape"]["buckets"][:5]:
                            response += f"- {threat['key']}: {threat['doc_count']} incidents\n"
                    
                    if 'severity_distribution' in ti:
                        response += "\n**Severity Distribution:**\n"
                        for severity in ti["severity_distribution"]["buckets"]:
                            response += f"- {severity['key']}: {severity['doc_count']} events\n"
                    
                    if 'failed_authentications' in ti:
                        failed_count = ti["failed_authentications"]["doc_count"]
                        response += f"\n**Failed Authentication Analysis:**\n"
                        response += f"Total Failed Logins: {failed_count}\n"
                        
                        if 'by_user' in ti["failed_authentications"] and ti["failed_authentications"]["by_user"]["buckets"]:
                            response += "**Top Targeted Users:**\n"
                            for user in ti["failed_authentications"]["by_user"]["buckets"]:
                                response += f"- {user['key']}: {user['doc_count']} failed attempts\n"
                
                response += f"\n**Intelligence Summary Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                
                return response
            else:
                return f"Error generating threat intelligence: {result['error']}"
        
        # Security Summary
        elif "security summary" in query_lower or "indices summary" in query_lower or "overview" in query_lower:
            result = self.es_client.get_security_summary()
            
            if result["success"]:
                response = "**Security Infrastructure Summary**\n\n"
                response += f"**Total Security Indices:** {result['total_indices']}\n\n"
                
                for index, info in result["indices_summary"].items():
                    if info.get("status") != "error":
                        response += f"**{index}:**\n"
                        response += f"- Total Documents: {info.get('total_documents', 0)}\n"
                        response += f"- Recent Activity (24h): {info.get('recent_24h', 0)}\n"
                        response += f"- Status: {info.get('status', 'unknown')}\n\n"
                
                return response
            else:
                return f"Error getting security summary: {result['error']}"
        
        # Continue with existing elasticsearch keywords logic...
        elasticsearch_keywords = [
            "show me", "find", "search", "list", "get", "display",
            "failed login", "login fail", "critical", "high severity",
            "authentication", "network", "security events", "top 10",
            "source ip", "recent events", "error", "404", "attack",
            "suspicious", "traffic", "unusual"
        ]
        
        if any(keyword in user_query.lower() for keyword in elasticsearch_keywords):
            try:
                # Execute query with automatic index selection
                result = self.es_client.execute_security_query(user_query)
                
                if not result["success"]:
                    return f"Elasticsearch Error: {result['error']}\n\nAvailable indices: {', '.join(self.es_client.get_available_indices())}"
                
                if result["total_hits"] == 0:
                    return f"No matching events found in {result.get('index_used', 'selected index')}.\n\nTry queries like:\n- 'Show me failed login attempts'\n- 'Find error responses'\n- 'List suspicious activity'"
                
                # Format response based on query type
                query_type = result.get('query_type', 'general_search')
                
                response = f"**{query_type.replace('_', ' ').title()} Results**\n"
                response += f"**Index:** {result.get('index_used', 'unknown')}\n"
                response += f"**Found {result['total_hits']} matching events** (showing top 10):\n\n"
                
                for i, event in enumerate(result["results"][:10], 1):
                    response += f"**Event {i}:**\n"
                    
                    # Handle different schemas
                    timestamp = event.get('@timestamp') or event.get('timestamp', 'N/A')
                    response += f"- Time: {timestamp}\n"
                    
                    if 'event_type' in event:  # Security events schema
                        response += f"- Type: {event.get('event_type', 'N/A')}\n"
                        response += f"- Severity: {event.get('severity', 'N/A')}\n"
                        response += f"- Source IP: {event.get('source_ip', 'N/A')}\n"
                        response += f"- Action: {event.get('action', 'N/A')}\n"
                        response += f"- User: {event.get('username', 'N/A')}\n"
                        response += f"- Description: {event.get('description', 'N/A')[:100]}...\n"
                    elif 'clientip' in event:  # Kibana logs schema  
                        response += f"- Client IP: {event.get('clientip', 'N/A')}\n"
                        response += f"- Response Code: {event.get('response', 'N/A')}\n"
                        response += f"- Request: {event.get('request', 'N/A')[:100]}...\n"
                        response += f"- User Agent: {event.get('agent', 'N/A')[:50]}...\n"
                        response += f"- Bytes: {event.get('bytes', 'N/A')}\n"
                        response += f"- Referer: {event.get('referer', 'N/A')[:50]}...\n"
                    else:
                        # Generic handling for unknown schemas
                        for key, value in list(event.items())[:6]:
                            if key not in ['@timestamp', 'timestamp']:
                                response += f"- {key}: {str(value)[:100]}{'...' if len(str(value)) > 100 else ''}\n"
                    
                    response += "\n"
                
                response += f"**Query executed in {result.get('took', 0)}ms**\n\n"
                response += f"**Try these advanced queries:**\n"
                response += f"- 'Show me threat intelligence summary'\n"
                response += f"- 'Find MITRE T1110 related events'\n"
                response += f"- 'Get security infrastructure overview'\n"
                response += f"- 'Analyze MITRE T1190 web attacks'"
                
                return response
                
            except Exception as e:
                return f"Error executing Elasticsearch query: {str(e)}"
        
        return None  # Use normal Gemini response

    @staticmethod
    def _concise_instructions():
        return (
            "IMPORTANT: If user asks for sample data, tables, or failed logins - ONLY provide the data/table with realistic corporate usernames. "
            "Do NOT include KQL queries, next steps, recommendations, or additional explanations unless specifically asked. "
            "For other questions: Respond in 3-4 short bullets, beginner-friendly, avoid jargon."
        )

    # Keep all your existing helper methods (_generate_realistic_usernames, etc.)
    @staticmethod
    def _generate_realistic_usernames(count=15):
        """Generate realistic corporate usernames following common IT naming conventions"""
        import random
        
        first_names = [
            "Sarah", "Michael", "Jennifer", "David", "Lisa", "Robert", "Michelle", "James",
            "Amanda", "Christopher", "Jessica", "Matthew", "Ashley", "Daniel", "Emily", "Joseph"
        ]
        
        last_names = [
            "Anderson", "Johnson", "Williams", "Brown", "Miller", "Davis", "Garcia", "Rodriguez",
            "Wilson", "Martinez", "Taylor", "Moore", "Jackson", "Martin", "Lee", "Thompson"
        ]
        
        usernames = []
        for i in range(count):
            first = random.choice(first_names)
            last = random.choice(last_names)
            
            patterns = [
                f"{first.lower()}.{last.lower()}",
                f"{first[0].lower()}{last.lower()}",
                f"{first.lower()}{last[0].lower()}"
            ]
            
            username = random.choice(patterns)
            while username in usernames:
                username = random.choice(patterns) + str(random.randint(1, 99))
            
            usernames.append(username)
        
        return usernames

    def insert_help_message(self):
        """Insert a comprehensive help message into the chat"""
        if ELASTICSEARCH_AVAILABLE and self.es_client and self.es_client.test_connection():
            # Get available indices for help message
            indices = self.es_client.get_available_indices()
            indices_text = ", ".join(indices) if indices else "None detected"
            
            help_content = f"""
**SIEM Assistant - Complete Guide with Elasticsearch Integration**

**Connected Indices:** {indices_text}

**Real Data Queries (Powered by Elasticsearch):**
- "Show me failed login attempts" - Analyze authentication failures
- "Find critical severity events" - View high-priority incidents  
- "List error responses" - Web security analysis
- "Search for suspicious activity" - Threat detection
- "Get threat intelligence summary" - Comprehensive threat landscape
- "Show me security infrastructure overview" - Multi-index analysis

**MITRE ATT&CK Integration:**
- "Find MITRE T1110 events" - Brute force attacks
- "Search for T1078 techniques" - Valid account abuse  
- "Analyze T1190 web attacks" - Public-facing app exploits
- "Show T1046 network scans" - Network reconnaissance

**Advanced Analytics:**
- "Get threat landscape analysis" - Multi-dimensional threat view
- "Show attack timeline" - Temporal analysis
- "List top attackers" - Source IP analysis
- "Analyze failed authentication patterns" - User behavior analysis

**Try these example queries:**
- "Show me recent suspicious web traffic"
- "Find authentication failures in last 24 hours" 
- "Get MITRE attack technique summary"
- "Analyze security events by severity"
            """
        else:
            help_content = """
**SIEM Assistant - Complete Guide**

**Security Analysis**: Investigate incidents and hunt basic anomalies
**Query Generation**: KQL, ES DSL, SPL, SQL with explanations
**Alert Triage**: Prioritize, suggest actions, auto-responses
**Log Analysis**: Parse logs, spot patterns and quick indicators
**Threat Intel**: IOC checks and brief context

**Elasticsearch Integration**: Currently unavailable. Please ensure Elasticsearch is running.

Try: "Show me yesterday's top 10 failed login attempts"
            """
        
        self.chat_manager.add_message("assistant", help_content)
        st.rerun()

    # Keep all your existing render methods (render_floating_buttons, render_chat, etc.)
    def render_floating_buttons(self):
        """Render floating feature buttons above chat input"""
        st.markdown("""
        <style>
        .floating-container {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 15px;
            padding: 15px;
            margin: 10px 0;
        }
        </style>
        """, unsafe_allow_html=True)
        
        st.markdown('<div class="floating-container">', unsafe_allow_html=True)
        st.markdown('<h4>Quick Actions</h4>', unsafe_allow_html=True)
        
        col1, col2, col3, col4 = st.columns([1, 1, 1, 1])
        
        with col1:
            if st.button("Alert Triage", key="proactive_btn_main"):
                st.session_state.show_proactive_modal = True
        
        with col2:
            if st.button("Query Builder", key="query_btn_main"):
                st.session_state.show_query_modal = True
        
        with col3:
            if st.button("Threat Intel", key="intel_btn_main"):
                self.chat_manager.add_message("user", "Show me threat intelligence summary")
                st.rerun()
        
        with col4:
            if st.button("MITRE Analysis", key="mitre_btn_main"):
                self.chat_manager.add_message("user", "Find MITRE T1110 related events")
                st.rerun()
        
        st.markdown('</div>', unsafe_allow_html=True)

    def render_chat(self):
        """Main chat interface with enhanced Elasticsearch integration"""
        st.markdown('<div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 15px; padding: 20px; margin: 10px 0;"><h2 style="color: white; text-align: center; margin-bottom: 0;">SIEM Security Assistant</h2></div>', unsafe_allow_html=True)
        
        # Show connection status
        if ELASTICSEARCH_AVAILABLE and self.es_client and self.es_client.test_connection():
            indices = self.es_client.get_available_indices()
            st.success(f"Connected to Elasticsearch - {len(indices)} security indices available")
        else:
            st.warning("Elasticsearch not connected - using simulated responses")
        
        try:
            messages = self.chat_manager.get_current_messages()
            
            for i, message in enumerate(messages):
                with st.chat_message(message["role"]):
                    if i > 0:
                        timestamp = datetime.now().strftime('%H:%M')
                        role_name = "Assistant" if message["role"] == "assistant" else "You"
                        st.markdown(f'<small style="color: #666;">{role_name} • {timestamp}</small>', unsafe_allow_html=True)
                    
                    st.write(message["content"])

            self.render_floating_buttons()
            
            if prompt := st.chat_input("Ask for security insights, threat analysis, or MITRE ATT&CK queries..."):
                self.chat_manager.add_message("user", prompt)
                
                with st.spinner("Analyzing your security query..."):
                    try:
                        # First, try Elasticsearch query
                        es_response = self.handle_elasticsearch_query(prompt)
                        
                        if es_response:
                            self.chat_manager.add_message("assistant", es_response)
                        else:
                            # Use normal Gemini response
                            siem_context = """
                            You are an expert SIEM assistant with deep knowledge of:
                            - Security Operations Center (SOC) workflows
                            - Threat detection and incident response
                            - MITRE ATT&CK framework and threat intelligence
                            - Log analysis and forensic investigation
                            - Security query languages (KQL, DSL, SPL)
                            
                            Provide actionable, technical guidance for security professionals.
                            Keep responses focused and avoid unnecessary explanations.
                            """
                            
                            response = self.gemini_client.generate_response(prompt, siem_context)
                            self.chat_manager.add_message("assistant", response)
                            
                    except Exception as e:
                        error_response = "I encountered an error processing your request. Please check your connection and try again."
                        self.chat_manager.add_message("assistant", error_response)
                        st.error(f"Debug info: {str(e)}")
                
                st.rerun()
                
        except Exception as e:
            st.error(f"Error in chat interface: {str(e)}")
