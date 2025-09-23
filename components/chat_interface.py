import streamlit as st
from utils.gemini_client import GeminiClient
from utils.chat_manager import ChatManager
from datetime import datetime

class SIEMChatInterface:
    def __init__(self):
        self.gemini_client = GeminiClient()
        self.chat_manager = ChatManager()
        
    def render_floating_buttons(self):
        """Render floating feature buttons above chat input"""
        # Enhanced CSS for better UI without the white bar
        st.markdown("""
        <style>
        /* Remove default margins and padding that create white space */
        .main .block-container {
            padding-bottom: 1rem;
        }
        
        /* Enhanced floating buttons container */
        .floating-buttons-container {
            position: sticky;
            bottom: 100px;
            z-index: 1000;
            margin: 0 -1rem 1rem -1rem;
            padding: 0;
        }
        
        .floating-buttons {
            background: linear-gradient(135deg, rgba(102, 126, 234, 0.95) 0%, rgba(118, 75, 162, 0.95) 100%);
            backdrop-filter: blur(15px);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 20px;
            padding: 20px;
            margin: 0 1rem;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
            animation: slideUp 0.5s ease-out;
        }
        
        @keyframes slideUp {
            from {
                transform: translateY(20px);
                opacity: 0;
            }
            to {
                transform: translateY(0);
                opacity: 1;
            }
        }
        
        .floating-buttons h4 {
            margin: 0 0 15px 0;
            color: white;
            font-size: 16px;
            font-weight: 600;
            text-align: center;
            text-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        
        /* Button styling */
        .floating-buttons .stButton > button {
            width: 100%;
            margin: 4px 0;
            border-radius: 12px;
            font-size: 14px;
            padding: 12px 16px;
            height: 45px;
            font-weight: 600;
            border: none;
            transition: all 0.3s ease;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.2);
        }
        
        .floating-buttons .stButton > button:hover {
            transform: translateY(-3px);
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.3);
        }
        
        /* Individual button colors with better contrast */
        .floating-buttons div[data-testid="column"]:nth-child(1) .stButton > button {
            background: linear-gradient(135deg, #ff6b6b, #ee5a52) !important;
            color: white !important;
            border: 2px solid rgba(255, 255, 255, 0.3) !important;
        }
        
        .floating-buttons div[data-testid="column"]:nth-child(2) .stButton > button {
            background: linear-gradient(135deg, #4ecdc4, #44a08d) !important;
            color: white !important;
            border: 2px solid rgba(255, 255, 255, 0.3) !important;
        }
        
        .floating-buttons div[data-testid="column"]:nth-child(3) .stButton > button {
            background: linear-gradient(135deg, #45b7d1, #2196f3) !important;
            color: white !important;
            border: 2px solid rgba(255, 255, 255, 0.3) !important;
        }
        
        .floating-buttons div[data-testid="column"]:nth-child(4) .stButton > button {
            background: linear-gradient(135deg, #96ceb4, #00b894) !important;
            color: white !important;
            border: 2px solid rgba(255, 255, 255, 0.3) !important;
        }
        
        /* Responsive design */
        @media (max-width: 768px) {
            .floating-buttons {
                margin: 0 0.5rem;
                padding: 15px;
                border-radius: 15px;
            }
            
            .floating-buttons .stButton > button {
                font-size: 12px;
                height: 40px;
                padding: 8px 12px;
            }
        }
        
        /* Remove extra spacing around chat messages */
        .stChatMessage {
            margin: 0.25rem 0;
        }
        
        /* Improve chat input styling */
        .stChatFloatingInputContainer {
            border-top: 1px solid rgba(255, 255, 255, 0.1);
            background: rgba(0, 0, 0, 0.8);
            backdrop-filter: blur(10px);
        }
        </style>
        """, unsafe_allow_html=True)
        
        # Create seamless floating container
        st.markdown('<div class="floating-buttons-container">', unsafe_allow_html=True)
        st.markdown('<div class="floating-buttons">', unsafe_allow_html=True)
        st.markdown('<h4>🚀 Quick Actions</h4>', unsafe_allow_html=True)
        
        col1, col2, col3, col4 = st.columns([1, 1, 1, 1])
        
        with col1:
            if st.button("🚨 Alert Triage", key="proactive_btn", help="Simulate and analyze high-severity security alerts"):
                st.session_state.show_proactive_modal = True
        
        with col2:
            if st.button("🔍 Query Builder", key="query_btn", help="Generate and explain KQL/DSL security queries"):
                st.session_state.show_query_modal = True
        
        with col3:
            if st.button("📊 Log Analyzer", key="log_btn", help="Analyze sample security logs and events"):
                st.session_state.show_log_modal = True
        
        with col4:
            if st.button("❓ Help Guide", key="help_btn", help="Get comprehensive SIEM analysis help"):
                self.insert_help_message()
        
        st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)
    
    def insert_help_message(self):
        """Insert a comprehensive help message into the chat"""
        help_content = """
🛡️ **SIEM Assistant - Complete Guide**

**🎯 What I Can Do:**
• **Security Analysis**: Investigate incidents, analyze attack patterns, threat hunting
• **Query Generation**: Create KQL and Elasticsearch DSL queries with explanations  
• **Alert Triage**: Prioritize alerts, suggest response actions, automate investigations
• **Log Analysis**: Parse security logs, identify anomalies, correlate events
• **Threat Intelligence**: IOC analysis, attribution, attack methodology insights

**🚀 Quick Start Commands:**
"Generate KQL query for failed SSH logins in last 24 hours"
"Analyze this IP: 192.168.1.100 for suspicious activity"
"Explain this alert: Multiple 404 errors from same source"
"How do I investigate lateral movement in network logs?"
"Show me indicators of ransomware activity"


**🔧 Feature Buttons:**
• **🚨 Alert Triage**: Simulate real security alerts with auto-analysis
• **🔍 Query Builder**: Create educational security queries step-by-step
• **📊 Log Analyzer**: Upload and analyze sample security event logs
• **❓ Help Guide**: Context-sensitive assistance (this message)

**💡 Pro Tips:**
- Ask follow-up questions for deeper analysis
- Request explanations in "beginner" or "expert" mode
- Use specific IOCs (IPs, domains, hashes) for targeted queries
- Ask for step-by-step incident response procedures

Ready to enhance your security operations? Just ask me anything! 🚀
        """
        
        self.chat_manager.add_message("assistant", help_content)
        st.rerun()
    
    def render_proactive_modal(self):
        """Render proactive triage modal with enhanced styling"""
        if st.session_state.get('show_proactive_modal', False):
            # Custom modal styling
            st.markdown("""
            <style>
            .modal-container {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                border-radius: 15px;
                padding: 2px;
                margin: 1rem 0;
            }
            
            .modal-content {
                background: rgba(255, 255, 255, 0.95);
                border-radius: 13px;
                padding: 20px;
            }
            </style>
            """, unsafe_allow_html=True)
            
            st.markdown('<div class="modal-container"><div class="modal-content">', unsafe_allow_html=True)
            
            with st.container():
                st.markdown("### 🚨 Proactive Alert Triage System")
                st.write("Simulate real-world security alerts and see how our AI assistant performs automated triage.")
                
                # Alert categories
                alert_categories = {
                    "Network Security": [
                        "DDoS Attack Detected - Multiple Sources",
                        "Suspicious DNS Tunneling Activity", 
                        "Port Scan from External IP",
                        "Unusual Outbound Traffic to Unknown Domains"
                    ],
                    "Authentication": [
                        "Brute Force Attack - SSH/RDP",
                        "Multiple Failed Login Attempts",
                        "Privilege Escalation Detected",
                        "Suspicious Login from New Location"
                    ],
                    "Web Security": [
                        "SQL Injection Attempt Blocked",
                        "Multiple 404 Errors from Same Source",
                        "Web Shell Upload Detected",
                        "XSS Attack Pattern Identified"
                    ],
                    "Malware & Threats": [
                        "Ransomware Encryption Activity",
                        "Command & Control Communication",
                        "Suspicious Process Execution",
                        "Lateral Movement Detected"
                    ]
                }
                
                # Category selection
                selected_category = st.selectbox("🎯 Select Alert Category:", list(alert_categories.keys()))
                selected_alert = st.selectbox("📋 Choose Specific Alert:", alert_categories[selected_category])
                
                # Severity and details
                col1, col2 = st.columns(2)
                with col1:
                    severity = st.selectbox("⚠️ Alert Severity:", ["Critical", "High", "Medium", "Low"])
                with col2:
                    auto_response = st.checkbox("🤖 Enable Auto-Response", value=True, help="Automatically execute response actions")
                
                # Action buttons
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    if st.button("🚀 Trigger Alert & Analyze", type="primary", use_container_width=True):
                        alert_analysis = self.generate_alert_analysis(selected_alert, severity, selected_category, auto_response)
                        self.chat_manager.add_message("assistant", alert_analysis)
                        st.session_state.show_proactive_modal = False
                        st.success("✅ Alert triggered and analyzed!")
                        st.rerun()
                
                with col2:
                    if st.button("📝 Customize", help="Modify alert parameters"):
                        st.info("💡 Use the dropdowns above to customize the alert scenario")
                
                with col3:
                    if st.button("❌ Close"):
                        st.session_state.show_proactive_modal = False
                        st.rerun()
            
            st.markdown('</div></div>', unsafe_allow_html=True)
    
    def generate_alert_analysis(self, alert_type, severity, category, auto_response):
        """Generate comprehensive alert analysis"""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        analysis_prompt = f"""
        Generate a realistic security alert analysis for:
        
        Alert: {alert_type}
        Category: {category}  
        Severity: {severity}
        Time: {current_time}
        Auto-Response: {auto_response}
        
        Provide a comprehensive analysis including:
        1. Alert summary with technical details
        2. Automated triage findings
        3. Threat assessment and risk level
        4. Recommended immediate actions
        5. Investigation queries to run
        6. If auto-response enabled, show actions taken
        
        Make it realistic, actionable, and educational for SOC analysts.
        """
        
        return self.gemini_client.generate_response("Analyze this security alert", analysis_prompt)
    
    def render_query_modal(self):
        """Render enhanced query builder modal"""
        if st.session_state.get('show_query_modal', False):
            st.markdown('<div class="modal-container"><div class="modal-content">', unsafe_allow_html=True)
            
            with st.container():
                st.markdown("### 🔍 Advanced Query Builder & Learning Engine")
                st.write("Create realistic security queries with step-by-step explanations for learning.")
                
                # Query configuration
                col1, col2 = st.columns(2)
                
                with col1:
                    query_type = st.selectbox("🔧 Query Language:", [
                        "KQL (Kusto Query Language)",
                        "Elasticsearch DSL", 
                        "Splunk SPL",
                        "SQL for Security"
                    ])
                
                with col2:
                    complexity_level = st.selectbox("📚 Complexity Level:", [
                        "Beginner (Basic filtering)",
                        "Intermediate (Joins & aggregations)", 
                        "Advanced (Complex analytics)",
                        "Expert (Threat hunting)"
                    ])
                
                # Scenario categories
                scenario_categories = {
                    "Authentication Analysis": [
                        "Failed login attempts by user/IP",
                        "Successful logins after failed attempts",
                        "Login anomalies by time/location",
                        "Privileged account usage patterns"
                    ],
                    "Network Security": [
                        "Unusual outbound connections",
                        "Port scanning detection",
                        "DNS query anomalies", 
                        "Data exfiltration patterns"
                    ],
                    "Threat Hunting": [
                        "Command & control indicators",
                        "Living-off-the-land techniques",
                        "Lateral movement detection",
                        "Persistence mechanisms"
                    ],
                    "Log Analysis": [
                        "Event correlation across sources",
                        "Time-based pattern analysis",
                        "Statistical anomaly detection",
                        "Baseline deviation queries"
                    ]
                }
                
                selected_category = st.selectbox("🎯 Query Category:", list(scenario_categories.keys()))
                selected_scenario = st.selectbox("📋 Specific Scenario:", scenario_categories[selected_category])
                
                # Custom input option
                st.markdown("**Or describe your custom query:**")
                custom_query = st.text_area("💭 Custom Query Description:", placeholder="e.g., Find all authentication events from IP addresses that had more than 10 failed attempts in the last hour...")
                
                # Action buttons
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    query_input = custom_query if custom_query.strip() else selected_scenario
                    if st.button("🚀 Generate Query & Explanation", type="primary", use_container_width=True) and query_input:
                        query_response = self.generate_comprehensive_query_explanation(query_type, query_input, complexity_level)
                        self.chat_manager.add_message("assistant", query_response)
                        st.session_state.show_query_modal = False
                        st.success("✅ Query generated with detailed explanation!")
                        st.rerun()
                
                with col2:
                    if st.button("💾 Save Template"):
                        st.info("💡 Template saving will be available in full version")
                
                with col3:
                    if st.button("❌ Close"):
                        st.session_state.show_query_modal = False
                        st.rerun()
            
            st.markdown('</div></div>', unsafe_allow_html=True)
    
    def generate_comprehensive_query_explanation(self, query_type, request, complexity):
        """Generate detailed query with comprehensive explanation"""
        clean_type = query_type.split(" ")[0]
        
        query_context = f"""
        Generate a {clean_type} security query for: "{request}"
        Complexity level: {complexity}
        
        Structure your response as:
        
        🎯 **Query Purpose & Context**
        [Explain what this query accomplishes and when to use it]
        
        🔧 **Generated Query**
        ```
        [The actual query code]
        ```
        
        📚 **Step-by-Step Breakdown**
        [Explain each component and why it's needed]
        
        🚀 **Expected Results**
        [Describe the output format and how to interpret results]
        
        💡 **Security Analysis Tips**
        [How to use results for threat detection/investigation]
        
        Make it comprehensive and educational for security analysts.
        """
        
        return self.gemini_client.generate_response(request, query_context)
    
    def render_log_modal(self):
        """Render log analysis modal"""
        if st.session_state.get('show_log_modal', False):
            st.markdown('<div class="modal-container"><div class="modal-content">', unsafe_allow_html=True)
            
            with st.container():
                st.markdown("### 📊 Security Log Analyzer")
                st.write("Upload or select sample security logs for automated analysis and insights.")
                
                # Analysis options
                analysis_type = st.selectbox("🔍 Analysis Type:", [
                    "General Security Event Analysis",
                    "Failed Authentication Analysis", 
                    "Network Traffic Analysis",
                    "Web Access Log Analysis",
                    "Firewall Log Analysis"
                ])
                
                # Sample log selector
                st.markdown("**Select Sample Logs:**")
                sample_logs = {
                    "Windows Security Events": "Sample Windows authentication and security events",
                    "Apache Access Logs": "Web server access logs with potential attacks",
                    "Firewall Logs": "Network firewall allow/deny decisions", 
                    "SSH Authentication Logs": "Linux SSH login attempts and outcomes",
                    "DNS Query Logs": "DNS resolution logs with potential threats"
                }
                
                selected_log_type = st.selectbox("📋 Log Type:", list(sample_logs.keys()))
                st.info(f"📝 {sample_logs[selected_log_type]}")
                
                # Analysis depth
                col1, col2 = st.columns(2)
                with col1:
                    analysis_depth = st.selectbox("🎯 Analysis Depth:", ["Quick Overview", "Detailed Analysis", "Deep Dive Investigation"])
                with col2:
                    include_recommendations = st.checkbox("💡 Include Security Recommendations", value=True)
                
                # Action buttons  
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    if st.button("🚀 Analyze Sample Logs", type="primary", use_container_width=True):
                        log_analysis = self.generate_log_analysis(selected_log_type, analysis_type, analysis_depth, include_recommendations)
                        self.chat_manager.add_message("assistant", log_analysis)
                        st.session_state.show_log_modal = False
                        st.success("✅ Log analysis completed!")
                        st.rerun()
                
                with col2:
                    if st.button("📤 Upload Custom"):
                        st.info("💡 Custom log upload will be available in full version")
                
                with col3:
                    if st.button("❌ Close"):
                        st.session_state.show_log_modal = False
                        st.rerun()
            
            st.markdown('</div></div>', unsafe_allow_html=True)
    
    def generate_log_analysis(self, log_type, analysis_type, depth, include_recommendations):
        """Generate comprehensive log analysis"""
        analysis_prompt = f"""
        Perform a {depth.lower()} security analysis of sample {log_type} focusing on {analysis_type}.
        
        Structure the analysis as:
        
        📊 **Log Analysis Summary**
        [Overview of log type, time range, and key metrics]
        
        🔍 **Security Findings**  
        [Specific security events, anomalies, and threats identified]
        
        🚨 **Alerts & Indicators**
        [Priority alerts, IOCs, and suspicious patterns found]
        
        📈 **Statistical Analysis**
        [Event counts, trends, and baseline deviations]
        
        🎯 **Key Insights**
        [Important conclusions and security implications]
        
        {f"💡 **Security Recommendations**" if include_recommendations else ""}
        {f"[Actionable recommendations for improving security posture]" if include_recommendations else ""}
        
        Make it realistic with specific examples, IP addresses, timestamps, and actionable insights.
        Present findings as if analyzing real security logs.
        """
        
        return self.gemini_client.generate_response(f"Analyze {log_type}", analysis_prompt)
    
    def render_chat(self):
        """Main chat interface with polished UI"""
        # Enhanced chat styling
        st.markdown("""
        <style>
        /* Remove unnecessary white space and improve chat appearance */
        .stChatMessage {
            margin: 0.5rem 0;
            border-radius: 15px;
            animation: messageSlideIn 0.3s ease-out;
        }
        
        @keyframes messageSlideIn {
            from {
                opacity: 0;
                transform: translateX(-10px);
            }
            to {
                opacity: 1;
                transform: translateX(0);
            }
        }
        
        /* Improve message timestamps */
        .message-timestamp {
            font-size: 0.75rem;
            color: #6c757d;
            margin-bottom: 0.5rem;
            font-weight: 500;
        }
        
        /* Enhanced header */
        .chat-header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            font-size: 1.5rem;
            font-weight: 700;
            margin-bottom: 1rem;
            text-align: center;
        }
        </style>
        """, unsafe_allow_html=True)
        
        st.markdown('<h2 class="chat-header">💬 SIEM Security Assistant</h2>', unsafe_allow_html=True)
        
        try:
            # Display chat messages
            messages = self.chat_manager.get_current_messages()
            
            # Chat container
            for i, message in enumerate(messages):
                with st.chat_message(message["role"]):
                    # Add message timestamp
                    if i > 0:  # Skip timestamp for initial message
                        timestamp = datetime.now().strftime('%H:%M')
                        role_emoji = "🤖" if message["role"] == "assistant" else "👤"
                        role_name = "Assistant" if message["role"] == "assistant" else "You"
                        st.markdown(f'<div class="message-timestamp">{role_emoji} {role_name} • {timestamp}</div>', unsafe_allow_html=True)
                    
                    st.write(message["content"])
            
            # Render all modals
            self.render_proactive_modal()
            self.render_query_modal() 
            self.render_log_modal()
            
            # Floating buttons (positioned before chat input)
            self.render_floating_buttons()
            
            # Chat input
            if prompt := st.chat_input("🔒 Ask about security analysis, threat hunting, incident response, or query generation..."):
                # Add user message
                self.chat_manager.add_message("user", prompt)
                
                # Generate assistant response
                with st.spinner("🔍 Analyzing security context..."):
                    siem_context = """
                    You are an expert SIEM (Security Information and Event Management) assistant with deep knowledge in:
                    
                    🛡️ CORE EXPERTISE:
                    - Security Operations Center (SOC) workflows and procedures
                    - Advanced threat detection and incident response methodologies  
                    - Log analysis, correlation, and forensic investigation techniques
                    - Threat hunting, IOC analysis, and attribution methods
                    - Security query languages: KQL, Elasticsearch DSL, Splunk SPL
                    - MITRE ATT&CK framework and threat intelligence integration
                    
                    🎯 RESPONSE GUIDELINES:
                    - Provide actionable, technical guidance for security professionals
                    - Include specific examples, queries, and step-by-step procedures when relevant
                    - Reference industry best practices and frameworks (NIST, MITRE, etc.)
                    - Explain complex concepts clearly for different skill levels
                    - Suggest follow-up investigations and correlation opportunities
                    - Always consider operational security and incident containment
                    
                    🚀 OUTPUT STYLE:
                    - Use clear sections with emojis for better readability
                    - Provide code examples in proper syntax-highlighted blocks
                    - Include practical tips and real-world scenarios
                    - Suggest next steps and complementary analysis techniques
                    """
                    
                    response = self.gemini_client.generate_response(prompt, siem_context)
                    self.chat_manager.add_message("assistant", response)
                    
                st.rerun()
                
        except Exception as e:
            st.error(f"Error in chat interface: {str(e)}")
            st.info("Please refresh the page if the issue persists.")
