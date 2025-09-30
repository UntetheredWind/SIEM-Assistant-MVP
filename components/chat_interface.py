import streamlit as st
import pandas as pd
import numpy as np
import altair as alt
import logging
import os
from datetime import datetime
from utils.gemini_client import GeminiClient
from utils.chat_manager import ChatManager


# Elasticsearch integration with error handling
ELASTICSEARCH_AVAILABLE = False
try:
    try:
        from integrations.elasticsearch_client import SimpleElasticsearchClient
    except ImportError:
        from Integrations.elasticsearch_client import SimpleElasticsearchClient

    ELASTICSEARCH_AVAILABLE = True
except ImportError as e:
    ELASTICSEARCH_AVAILABLE = False
except Exception as e:
    ELASTICSEARCH_AVAILABLE = False


# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SIEMChatInterface:
    def __init__(self):
        self.gemini_client = GeminiClient()
        self.chat_manager = ChatManager()
        self.es_client = None
        
        if ELASTICSEARCH_AVAILABLE:
            try:
                self.es_client = SimpleElasticsearchClient()
                if self.es_client and self.es_client.test_connection():
                    logger.info("[SUCCESS] Elasticsearch client initialized.")
                else:
                    logger.warning("[WARNING] Elasticsearch client created but connection failed.")
            except Exception as e:
                logger.error(f"[ERROR] Failed to initialize Elasticsearch client: {str(e)}")
                self.es_client = None

        st.session_state.setdefault("insight_cards", None)
        st.session_state.setdefault("time_window_days", 7)
        st.session_state.setdefault("pending_response", False)

    def render_floating_buttons(self):
        """Render floating feature buttons above chat input."""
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
            if st.button("Alert Triage", key="alert_triage_btn", use_container_width=True):
                self.chat_manager.add_message("user", "Show me recent high-severity security alerts from Elasticsearch")
                st.session_state.pending_response = True
                st.rerun()
        with col2:
            if st.button("Query Builder", key="query_builder_btn", use_container_width=True):
                self.chat_manager.add_message("user", "Teach me how to build a KQL query for detecting failed login attempts. Include syntax, best practices, and example query.")
                st.session_state.pending_response = True
                st.rerun()
        with col3:
            if st.button("Threat Intel", key="threat_intel_btn", use_container_width=True):
                self.chat_manager.add_message("user", "Show me threat intelligence summary from Elasticsearch")
                st.session_state.pending_response = True
                st.rerun()
        with col4:
            if st.button("MITRE Analysis", key="mitre_analysis_btn", use_container_width=True):
                self.chat_manager.add_message("user", "Find MITRE T1110 related events in Elasticsearch")
                st.session_state.pending_response = True
                st.rerun()
        st.markdown('</div>', unsafe_allow_html=True)

    def _is_educational_query(self, query: str) -> bool:
        """Determine if query is asking for help/learning vs actual data retrieval"""
        query_lower = query.lower()
        
        educational_keywords = [
            "how to", "teach me", "explain", "what is", "help me build",
            "help me write", "help me create", "show me how", "guide me",
            "tutorial", "learn", "understand", "best practice", "example of",
            "how can i", "how do i", "walk me through", "step by step"
        ]
        
        return any(keyword in query_lower for keyword in educational_keywords)

    def _generate_response(self, prompt: str, es_connected: bool) -> str:
        """Generate response from either Elasticsearch or Gemini"""
        response = None
        
        try:
            # Check if this is an educational query - always use Gemini for these
            if self._is_educational_query(prompt):
                logger.info("Detected educational query - using Gemini")
                
                siem_context = """
You are an expert SIEM security instructor helping analysts learn security analysis skills.
Focus on teaching concepts, query syntax, best practices, and providing clear examples.
When asked about building queries, provide:
1. Complete, working query examples
2. Explanation of each component
3. Best practices and common pitfalls
4. Variations for different scenarios

Be thorough but clear. Use code blocks for queries.
"""
                response = self.gemini_client.generate_response(prompt, siem_context)
                return response if response and response.strip() else "Unable to generate educational content. Please try again."
            
            # Not educational - try Elasticsearch for data queries
            if es_connected and self.es_client:
                logger.info("Trying Elasticsearch for data query...")
                es_response = self.handle_elasticsearch_query(prompt)
                if es_response and es_response.strip():
                    logger.info(f"ES response: {len(es_response)} chars")
                    return es_response
            
            # Fallback to Gemini for general queries
            logger.info("Using Gemini AI for general query...")
            
            siem_context = """
You are an expert SIEM security assistant helping analysts with:
- Security event analysis and threat detection
- MITRE ATT&CK framework and tactics
- Query building (KQL, Elasticsearch DSL, SPL)
- Incident response and log analysis
- Security best practices and SOC workflows

Provide clear, actionable, technical guidance.
Keep responses focused and practical.
"""
            
            response = self.gemini_client.generate_response(prompt, siem_context)
            logger.info(f"Gemini response: {len(response) if response else 0} chars")
            
            # Validate response
            if not response or not response.strip():
                logger.error("Empty response from both ES and Gemini")
                response = (
                    "Unable to generate response\n\n"
                    "Troubleshooting steps:\n"
                    "1. Check your GOOGLE_API_KEY in .env file\n"
                    "2. Verify Gemini API quota and billing\n"
                    "3. Try a different question\n"
                    "4. Check terminal logs for detailed errors\n\n"
                    "Example queries:\n"
                    "- What is a brute force attack?\n"
                    "- Help me write a KQL query\n"
                    "- Explain MITRE ATT&CK framework"
                )
            
            return response
            
        except Exception as e:
            logger.error(f"Error generating response: {str(e)}", exc_info=True)
            return (
                f"Error processing your request\n\n"
                f"``````\n\n"
                f"Please try:\n"
                f"- Rephrasing your question\n"
                f"- Using simpler terminology\n"
                f"- Checking the terminal logs"
            )

    def render_chat(self):
        """Main chat interface with enhanced error handling"""
        st.markdown('<div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 15px; padding: 20px; margin: 10px 0;"><h2 style="color: white; text-align: center; margin-bottom: 0;">SIEM Security Assistant</h2></div>', unsafe_allow_html=True)

        # Connection status
        es_connected = False
        if ELASTICSEARCH_AVAILABLE and self.es_client:
            try:
                es_connected = self.es_client.test_connection()
                if es_connected:
                    indices = self.es_client.get_available_indices()
                    st.success(f"Elasticsearch: {len(indices)} indices ready")
                else:
                    st.warning("Elasticsearch: Not connected")
            except Exception as e:
                st.warning(f"Elasticsearch unavailable")
                logger.warning(f"ES check failed: {str(e)}")
        else:
            st.info("Running in AI-only mode (Elasticsearch disabled)")

        # Test Gemini connection once
        if "gemini_tested" not in st.session_state:
            with st.spinner("Testing AI connection..."):
                try:
                    if self.gemini_client.test_connection():
                        st.session_state.gemini_tested = True
                        st.success("Gemini AI: Connected")
                    else:
                        st.session_state.gemini_tested = False
                        st.error("Gemini AI: Connection failed")
                except Exception as e:
                    st.session_state.gemini_tested = False
                    st.error(f"Gemini error: {str(e)[:80]}")

        try:
            # Get and display messages
            messages = self.chat_manager.get_current_messages()
            logger.info(f"Rendering {len(messages)} messages")
            
            if not messages:
                logger.warning("No messages in current session!")
                st.info("Start a conversation by typing a question below or click a Quick Action button.")
            
            # Display each message
            for i, message in enumerate(messages):
                role = message.get("role", "assistant")
                content = message.get("content", "")
                
                with st.chat_message(role):
                    if i > 0:
                        timestamp = message.get("timestamp", datetime.now())
                        if isinstance(timestamp, datetime):
                            time_str = timestamp.strftime('%H:%M')
                        else:
                            time_str = datetime.now().strftime('%H:%M')
                        
                        role_name = "Assistant" if role == "assistant" else "You"
                        st.markdown(f'<small style="color: #888;">{role_name} • {time_str}</small>', unsafe_allow_html=True)
                    
                    # Display content
                    if content and content.strip():
                        st.markdown(content)
                    else:
                        st.warning("Empty message")
                        logger.warning(f"Empty message at index {i}")

            # Render action buttons
            self.render_floating_buttons()

            # Check if we need to generate a response from button click
            if st.session_state.get("pending_response", False):
                logger.info("Processing pending response from button click")
                st.session_state.pending_response = False
                
                # Get the last user message
                if messages and messages[-1]["role"] == "user":
                    prompt = messages[-1]["content"]
                    logger.info(f"Generating response for: {prompt[:50]}...")
                    
                    with st.spinner("Analyzing your query..."):
                        response = self._generate_response(prompt, es_connected)
                        self.chat_manager.add_message("assistant", response)
                        logger.info("Assistant response added to chat")
                    
                    st.rerun()

            # Handle new input from chat box
            if prompt := st.chat_input("Ask about security events, threats, MITRE techniques, or query building..."):
                logger.info(f"New prompt received: {prompt[:50]}...")
                
                # Add user message immediately
                self.chat_manager.add_message("user", prompt)
                logger.info("User message added to chat")
                
                # Generate response
                with st.spinner("Analyzing your query..."):
                    response = self._generate_response(prompt, es_connected)
                    self.chat_manager.add_message("assistant", response)
                    logger.info("Assistant response added to chat")
                
                # Force refresh to show new messages
                logger.info("Triggering UI refresh...")
                st.rerun()

        except Exception as e:
            st.error(f"Critical error: {str(e)}")
            logger.error(f"render_chat error: {str(e)}", exc_info=True)
            st.info("Please refresh the page (F5) if the issue persists.")
            
            # Show debug info in development mode
            if os.getenv("DEBUG_MODE", "false").lower() == "true":
                st.exception(e)

    def handle_elasticsearch_query(self, user_query: str):
        """Enhanced ES query handler; returns None if not an ES query."""
        if not ELASTICSEARCH_AVAILABLE or not self.es_client:
            logger.info("Elasticsearch not available.")
            return None

        try:
            if not self.es_client.test_connection():
                logger.warning("Elasticsearch connection failed.")
                return None
        except Exception as e:
            logger.error(f"ES test error: {str(e)}")
            return None

        query_lower = user_query.lower()

        try:
            # MITRE ATT&CK queries
            if "mitre" in query_lower or any(t in query_lower for t in ["t1110", "t1078", "t1046", "t1059", "t1190"]):
                import re
                technique_match = re.search(r't\d{4}', query_lower)
                if technique_match:
                    try:
                        technique = technique_match.group()
                        result = self.es_client.search_by_mitre_attack(technique)
                        if result.get("success"):
                            return self._format_mitre_response(result)
                        else:
                            return f"Error: {result.get('error', 'Unknown')}"
                    except Exception as e:
                        logger.error(f"MITRE query error: {str(e)}")
                        return f"Error processing MITRE query: {str(e)[:100]}"

                return "Please specify a MITRE technique ID (e.g. T1110, T1078, T1046, T1059, T1190)"

            # Threat Intelligence Summary
            elif "threat intelligence" in query_lower or "threat landscape" in query_lower or "threat summary" in query_lower:
                try:
                    result = self.es_client.get_threat_intelligence_summary()
                    if result.get("success"):
                        return self._format_threat_intel_response(result)
                    else:
                        return f"Error: {result.get('error', 'Unknown')}"
                except Exception as e:
                    logger.error(f"TI query error: {str(e)}")
                    return f"Error processing Threat Intelligence query: {str(e)[:100]}"

            # Security Summary
            elif "security summary" in query_lower or "indices summary" in query_lower or "overview" in query_lower:
                try:
                    result = self.es_client.get_security_summary()
                    if result.get("success"):
                        return self._format_security_summary(result)
                    else:
                        return f"Error: {result.get('error', 'Unknown')}"
                except Exception as e:
                    logger.error(f"Security summary query error: {str(e)}")
                    return f"Error processing Security Summary: {str(e)[:100]}"

            # Data retrieval keywords - only trigger for explicit data requests
            data_retrieval_keywords = [
                "show me", "find", "search", "list", "get", "display",
                "failed login", "login fail", "critical", "high severity",
                "authentication", "network", "security events", "top 10",
                "source ip", "recent events", "error", "404", "attack",
                "suspicious", "traffic", "unusual", "alert"
            ]

            if any(keyword in query_lower for keyword in data_retrieval_keywords):
                try:
                    result = self.es_client.execute_security_query(user_query)
                    if not result.get("success"):
                        indices = self.es_client.get_available_indices()
                        return f"Elasticsearch Error: {result.get('error', 'Unknown')}\nAvailable indices: {', '.join(indices)}"

                    if result.get("total_hits", 0) == 0:
                        return ("No matching events found.\nTry queries like:\n"
                                "- Show me failed login attempts\n"
                                "- Find error responses\n"
                                "- List suspicious activity")

                    return self._format_es_results(result)
                except Exception as e:
                    logger.error(f"General ES query error: {str(e)}")
                    return f"Error executing ES query: {str(e)[:100]}"

        except Exception as e:
            logger.error(f"ES query error outer: {str(e)}")
            return None

        return None

    def _format_mitre_response(self, result: dict) -> str:
        response = f"**MITRE ATT&CK: {result['mitre_technique']}**\n\n"
        response += f"**Technique:** {result.get('technique_name', 'Unknown')}\n"
        response += f"**Tactic:** {result.get('tactic', 'Unknown')}\n"
        response += f"**Description:** {result.get('description', 'No description available')}\n"
        response += f"**Index:** {result.get('index_searched', 'N/A')}\n\n"
        response += f"**Found {result.get('total_hits', 0)} related events:**\n\n"
        
        for i, event in enumerate(result.get("results", [])[:5], 1):
            timestamp = event.get('@timestamp', event.get('timestamp', 'N/A'))
            response += f"**Event {i}:**\n"
            response += f"- Time: {timestamp}\n"
            response += f"- Severity: {event.get('severity', 'N/A')}\n"
            response += f"- Source IP: {event.get('source_ip', 'N/A')}\n"
            response += f"- Action: {event.get('action', 'N/A')}\n\n"
        
        return response

    def _format_threat_intel_response(self, result: dict) -> str:
        ti = result.get("threat_intelligence", {})
        response = f"**Threat Intelligence Summary**\n\n"
        response += f"**Index:** {result.get('index_analyzed', 'N/A')}\n"
        response += f"**Total Events:** {result.get('total_events', 0):,}\n\n"
        
        if 'threat_landscape' in ti:
            response += "**Top Threat Types:**\n"
            for threat in ti["threat_landscape"].get("buckets", [])[:5]:
                response += f"- {threat['key']}: {threat['doc_count']:,} incidents\n"
        
        if 'severity_distribution' in ti:
            response += "\n**Severity Distribution:**\n"
            for severity in ti["severity_distribution"].get("buckets", []):
                response += f"- {severity['key']}: {severity['doc_count']:,} events\n"
        
        if 'failed_authentications' in ti:
            failed_count = ti["failed_authentications"].get("doc_count", 0)
            if failed_count > 0:
                response += f"\n**Failed Authentication Analysis:**\n"
                response += f"Total Failed Logins: {failed_count:,}\n"
                if 'by_user' in ti["failed_authentications"]:
                    response += "\n**Top Targeted Users:**\n"
                    for user in ti["failed_authentications"]["by_user"].get("buckets", [])[:5]:
                        response += f"- {user['key']}: {user['doc_count']:,} failed attempts\n"
        
        return response

    def _format_security_summary(self, result: dict) -> str:
        response = "**Security Infrastructure Summary**\n\n"
        response += f"**Total Security Indices:** {result.get('total_indices', 0)}\n\n"
        
        for index, info in result.get("indices_summary", {}).items():
            if info.get("status") != "error":
                response += f"**{index}:**\n"
                response += f"- Total Documents: {info.get('total_documents', 0):,}\n"
                response += f"- Recent Activity (24h): {info.get('recent_24h', 0):,}\n"
                response += f"- Status: {info.get('status', 'unknown').upper()}\n\n"
        
        return response

    def _format_es_results(self, result: dict) -> str:
        query_type = result.get('query_type', 'General Search')
        response = f"**{query_type.replace('_', ' ').title()}**\n\n"
        response += f"**Index:** {result.get('index_used', 'N/A')}\n"
        response += f"**Found {result.get('total_hits', 0):,} events** (showing top 10)\n\n"
        
        for i, event in enumerate(result.get("results", [])[:10], 1):
            response += f"**Event {i}:**\n"
            timestamp = event.get('@timestamp', event.get('timestamp', 'N/A'))
            response += f"- Time: {timestamp}\n"
            
            # Handle different schemas
            if 'event_type' in event:
                response += f"- Type: {event.get('event_type', 'N/A')}\n"
                response += f"- Severity: {event.get('severity', 'N/A')}\n"
                response += f"- Source IP: {event.get('source_ip', 'N/A')}\n"
                response += f"- User: {event.get('username', 'N/A')}\n"
            elif 'clientip' in event:
                response += f"- Client IP: {event.get('clientip', 'N/A')}\n"
                response += f"- Response: {event.get('response', 'N/A')}\n"
                response += f"- Request: {event.get('request', 'N/A')[:80]}...\n"
            else:
                # Generic handling
                for key, value in list(event.items())[:5]:
                    if key not in ['@timestamp', 'timestamp']:
                        response += f"- {key}: {str(value)[:80]}\n"
            
            response += "\n"
        
        response += f"\n**Query Time:** {result.get('took', 0)}ms\n"
        return response
