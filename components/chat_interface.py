import streamlit as st
import pandas as pd
import numpy as np
import altair as alt
from utils.gemini_client import GeminiClient
from utils.chat_manager import ChatManager
from datetime import datetime, timedelta


class SIEMChatInterface:
    def __init__(self):
        self.gemini_client = GeminiClient()
        self.chat_manager = ChatManager()

        # init session keys for insight cards
        st.session_state.setdefault("insight_cards", None)
        st.session_state.setdefault("time_window_days", 7)

    # ---------- NEW: Realistic corporate username generation ----------
    @staticmethod
    def _generate_realistic_usernames(count=15):
        """Generate realistic corporate usernames following common IT naming conventions"""
        import random
        
        # Common first names in corporate environments
        first_names = [
            "Sarah", "Michael", "Jennifer", "David", "Lisa", "Robert", "Michelle", "James",
            "Amanda", "Christopher", "Jessica", "Matthew", "Ashley", "Daniel", "Emily", "Joseph",
            "Rachel", "Andrew", "Lauren", "Kevin", "Nicole", "Brian", "Stephanie", "Mark",
            "Melissa", "Steven", "Rebecca", "Ryan", "Amy", "Thomas", "Elizabeth", "Jason",
            "Karen", "Timothy", "Maria", "Anthony", "Sandra", "Jonathan", "Susan", "Richard",
            "Angela", "Paul", "Catherine", "Kenneth", "Helen", "Charles", "Patricia", "Scott"
        ]
        
        # Common surnames in corporate environments  
        last_names = [
            "Anderson", "Johnson", "Williams", "Brown", "Miller", "Davis", "Garcia", "Rodriguez",
            "Wilson", "Martinez", "Taylor", "Moore", "Jackson", "Martin", "Lee", "Thompson",
            "White", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Hall", "Allen",
            "Young", "King", "Wright", "Lopez", "Hill", "Scott", "Green", "Adams",
            "Baker", "Nelson", "Carter", "Mitchell", "Perez", "Roberts", "Turner", "Phillips",
            "Campbell", "Parker", "Evans", "Edwards", "Collins", "Stewart", "Sanchez", "Morris"
        ]
        
        # Corporate departments for service accounts
        departments = ["it", "hr", "finance", "sales", "marketing", "ops", "security", "admin"]
        
        usernames = []
        used_combinations = set()
        
        # Generate various naming convention patterns commonly used in enterprises
        for i in range(count):
            first = random.choice(first_names)
            last = random.choice(last_names)
            
            # Ensure unique combinations
            combo = f"{first}{last}{i}"
            if combo in used_combinations:
                continue
            used_combinations.add(combo)
            
            # Common corporate naming patterns
            patterns = [
                f"{first.lower()}.{last.lower()}",  # john.smith (most common)
                f"{first[0].lower()}{last.lower()}",  # jsmith  
                f"{first.lower()}{last[0].lower()}",  # johns
                f"{first[0].lower()}.{last.lower()}",  # j.smith
                f"{last.lower()}.{first[0].lower()}",  # smith.j
                f"{first.lower()}{last.lower()[0:3]}",  # johnsmi
            ]
            
            # Add some service accounts and admin accounts for first few entries
            if i < 3:
                admin_patterns = [
                    f"adm.{first.lower()}.{last.lower()}",  # adm.john.smith
                    f"svc.{random.choice(departments)}",  # svc.security
                    f"admin.{first[0].lower()}{last.lower()}",  # admin.jsmith
                ]
                patterns.extend(admin_patterns)
            
            username = random.choice(patterns)
            # Ensure no duplicates
            while username in usernames:
                username = random.choice(patterns) + str(random.randint(1, 99))
            
            usernames.append(username)
        
        return usernames

    # ---------- ENHANCED: sample SIEM data with realistic usernames ----------
    @staticmethod
    def _generate_sample_siem_data(days: int = 7, n_ips: int = 10):
        rng = np.random.default_rng(42)
        severities = ["Critical", "High", "Medium", "Low"]
        # realistic-looking but deterministic counts
        counts = {
            "Critical": int(rng.integers(15, 35)),
            "High": int(rng.integers(60, 90)),
            "Medium": int(rng.integers(30, 55)),
            "Low": int(rng.integers(5, 25)),
        }
        sev_df = pd.DataFrame(
            [{"Severity": s, "Count": counts[s]} for s in severities]
        )

        # top IPs (sorted by count)
        base = datetime.now()
        ips = [
            f"{rng.integers(1, 255)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
            for _ in range(n_ips)
        ]
        counts = rng.integers(8, 40, size=n_ips)
        last_seen = [
            (base - timedelta(days=int(d))).date() for d in rng.integers(0, days, size=n_ips)
        ]
        ip_df = (
            pd.DataFrame(
                {"Source IP": ips, "Incident Count": counts, "Last Seen": pd.to_datetime(last_seen)}
            )
            .sort_values("Incident Count", ascending=False)
            .reset_index(drop=True)
        )
        return sev_df, ip_df

    # ---------- NEW: Enhanced sample data with realistic usernames for failed logins ----------
    @staticmethod 
    def _generate_failed_login_data(days: int = 7, n_entries: int = 10):
        """Generate realistic failed login attempt data with corporate usernames"""
        rng = np.random.default_rng(42)
        
        # Get realistic usernames
        usernames = SIEMChatInterface._generate_realistic_usernames(n_entries)
        
        base = datetime.now()
        
        # Generate realistic data
        failed_counts = rng.integers(3, 25, size=n_entries)
        last_attempt = [
            (base - timedelta(hours=int(h))).strftime('%Y-%m-%d %H:%M:%S') 
            for h in rng.integers(1, 48, size=n_entries)
        ]
        
        # Generate source IPs (some repeated to show patterns)
        source_ips = [
            f"{rng.integers(10, 192)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
            for _ in range(n_entries)
        ]
        
        # Account status (locked/active)
        statuses = rng.choice(["Active", "Locked", "Active", "Active"], size=n_entries)  # More active accounts
        
        login_df = pd.DataFrame({
            "Username": usernames,
            "Failed Attempts": failed_counts,
            "Source IP": source_ips,
            "Last Attempt": last_attempt,
            "Account Status": statuses
        }).sort_values("Failed Attempts", ascending=False).reset_index(drop=True)
        
        return login_df

    # ---------- UPDATED: More restrictive concise mode ----------
    @staticmethod
    def _concise_instructions():
        return (
            "IMPORTANT: If user asks for sample data, tables, or failed logins - ONLY provide the data/table with realistic corporate usernames. "
            "Do NOT include KQL queries, next steps, recommendations, or additional explanations unless specifically asked. "
            "For other questions: Respond in 3-4 short bullets, beginner-friendly, avoid jargon."
        )

    # ---------- ENHANCED: render insight cards with username data ----------
    def _render_insight_cards(self):
        if not st.session_state.get("insight_cards"):
            return

        card_type = st.session_state["insight_cards"]["type"]
        
        if card_type == "failed_logins":
            # Render failed login table with realistic usernames
            login_df = st.session_state["insight_cards"]["data"]
            title_suffix = st.session_state["insight_cards"]["title"]
            
            with st.container():
                st.markdown(
                    """
                    <div style="
                        background: rgba(255,255,255,0.95);
                        border-radius: 14px; padding: 16px; margin: 0 0 12px 0;
                        border: 1px solid rgba(0,0,0,0.05);">
                    """,
                    unsafe_allow_html=True,
                )
                st.markdown(f"**Top 10 Failed Login Attempts — {title_suffix}**")
                st.dataframe(
                    login_df.head(10),
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "Username": st.column_config.TextColumn("Username", width="medium"),
                        "Failed Attempts": st.column_config.NumberColumn("Failed Attempts", format="%d"),
                        "Source IP": st.column_config.TextColumn("Source IP", width="medium"),
                        "Last Attempt": st.column_config.TextColumn("Last Attempt", width="medium"),
                        "Account Status": st.column_config.TextColumn("Account Status", width="small")
                    },
                )
                st.markdown("</div>", unsafe_allow_html=True)
                
        elif card_type == "incidents_severity":
            # Original severity chart and IP table
            sev_df, ip_df = st.session_state["insight_cards"]["data"]
            title_suffix = st.session_state["insight_cards"]["title"]
            
            # Card: Incidents by Severity (horizontal bars)
            with st.container():
                st.markdown(
                    """
                    <div style="
                        background: rgba(255,255,255,0.95);
                        border-radius: 14px; padding: 16px; margin: 0 0 12px 0;
                        border: 1px solid rgba(0,0,0,0.05);">
                    """,
                    unsafe_allow_html=True,
                )
                st.markdown(f"**Incidents by Severity** — {title_suffix}")
                chart = (
                    alt.Chart(sev_df)
                    .mark_bar(cornerRadius=6)
                    .encode(
                        x=alt.X("Count:Q", title="Incidents"),
                        y=alt.Y("Severity:N", sort=["Critical", "High", "Medium", "Low"]),
                        tooltip=["Severity", "Count"],
                    )
                    .properties(height=140)
                )
                st.altair_chart(chart, use_container_width=True)
                st.markdown("</div>", unsafe_allow_html=True)

            # Card: Top 10 Source IPs — interactive table
            with st.container():
                st.markdown(
                    """
                    <div style="
                        background: rgba(255,255,255,0.95);
                        border-radius: 14px; padding: 16px; margin: 0 0 8px 0;
                        border: 1px solid rgba(0,0,0,0.05);">
                    """,
                    unsafe_allow_html=True,
                )
                st.markdown(f"**Top 10 Source IPs — Last {st.session_state['time_window_days']} Days**")
                st.dataframe(
                    ip_df.head(10),
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "Incident Count": st.column_config.NumberColumn("Incident Count", format="%d"),
                        "Last Seen": st.column_config.DateColumn("Last Seen", format="YYYY-MM-DD"),
                    },
                )
                st.markdown("</div>", unsafe_allow_html=True)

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
        st.markdown('<h4>Quick Actions</h4>', unsafe_allow_html=True)
        
        col1, col2, col3, col4 = st.columns([1, 1, 1, 1])
        
        with col1:
            if st.button("Alert Triage", key="proactive_btn", help="Simulate and analyze high-severity security alerts"):
                st.session_state.show_proactive_modal = True
        
        with col2:
            if st.button("Query Builder", key="query_btn", help="Generate and explain KQL/DSL security queries"):
                st.session_state.show_query_modal = True
        
        with col3:
            if st.button("Log Analyzer", key="log_btn", help="Analyze sample security logs and events"):
                st.session_state.show_log_modal = True
        
        with col4:
            if st.button("Help Guide", key="help_btn", help="Get comprehensive SIEM analysis help"):
                self.insert_help_message()
        
        st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)
    
    def insert_help_message(self):
        """Insert a comprehensive help message into the chat"""
        help_content = """
🛡️ **SIEM Assistant - Complete Guide**

• **Security Analysis**: Investigate incidents and hunt basic anomalies.
• **Query Generation**: KQL, ES DSL, SPL, SQL – with short notes.
• **Alert Triage**: Prioritize, suggest actions, auto-responses.
• **Log Analysis**: Parse logs, spot patterns and quick indicators.
• **Threat Intel**: IOC checks and brief context.

Try: "Show me yesterday's top 10 failed login attempts".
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
                st.markdown("### Proactive Alert Triage System")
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
                selected_category = st.selectbox("Select Alert Category:", list(alert_categories.keys()))
                selected_alert = st.selectbox("Choose Specific Alert:", alert_categories[selected_category])
                
                # Severity and details
                col1, col2 = st.columns(2)
                with col1:
                    severity = st.selectbox("Alert Severity:", ["Critical", "High", "Medium", "Low"])
                with col2:
                    auto_response = st.checkbox("Enable Auto-Response", value=True, help="Automatically execute response actions")
                
                # Action buttons
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    if st.button("Trigger Alert & Analyze", type="primary", use_container_width=True):
                        alert_analysis = self.generate_alert_analysis(selected_alert, severity, selected_category, auto_response)
                        self.chat_manager.add_message("assistant", alert_analysis)
                        st.session_state.show_proactive_modal = False
                        st.success("Alert triggered and analyzed!")
                        st.rerun()
                
                with col2:
                    if st.button("Customize", help="Modify alert parameters"):
                        st.info("Use the dropdowns above to customize the alert scenario")
                
                with col3:
                    if st.button("Close"):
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
        
        {self._concise_instructions()}
        
        Provide a brief analysis including:
        • Alert summary with key details
        • Risk level assessment
        • 2-3 immediate actions
        • One sample query if relevant
        
        Keep it short, actionable, and beginner-friendly.
        """
        
        return self.gemini_client.generate_response("Analyze this security alert", analysis_prompt)
    
    def render_query_modal(self):
        """Render enhanced query builder modal"""
        if st.session_state.get('show_query_modal', False):
            st.markdown('<div class="modal-container"><div class="modal-content">', unsafe_allow_html=True)
            
            with st.container():
                st.markdown("### Advanced Query Builder & Learning Engine")
                st.write("Create realistic security queries with step-by-step explanations for learning.")
                
                # Query configuration
                col1, col2 = st.columns(2)
                
                with col1:
                    query_type = st.selectbox("Query Language:", [
                        "KQL (Kusto Query Language)",
                        "Elasticsearch DSL", 
                        "Splunk SPL",
                        "SQL for Security"
                    ])
                
                with col2:
                    complexity_level = st.selectbox("Complexity Level:", [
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
                
                selected_category = st.selectbox("Query Category:", list(scenario_categories.keys()))
                selected_scenario = st.selectbox("Specific Scenario:", scenario_categories[selected_category])
                
                # Custom input option
                st.markdown("**Or describe your custom query:**")
                custom_query = st.text_area("Custom Query Description:", placeholder="e.g., Find all authentication events from IP addresses that had more than 10 failed attempts in the last hour...")
                
                # Action buttons
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    query_input = custom_query if custom_query.strip() else selected_scenario
                    if st.button("Generate Query & Explanation", type="primary", use_container_width=True) and query_input:
                        query_response = self.generate_comprehensive_query_explanation(query_type, query_input, complexity_level)
                        self.chat_manager.add_message("assistant", query_response)
                        st.session_state.show_query_modal = False
                        st.success("Query generated with detailed explanation!")
                        st.rerun()
                
                with col2:
                    if st.button("Save Template"):
                        st.info("Template saving will be available in full version")
                
                with col3:
                    if st.button("Close"):
                        st.session_state.show_query_modal = False
                        st.rerun()
            
            st.markdown('</div></div>', unsafe_allow_html=True)
    
    def generate_comprehensive_query_explanation(self, query_type, request, complexity):
        """Generate detailed query with comprehensive explanation"""
        clean_type = query_type.split(" ")[0]
        
        query_context = f"""
        Generate a {clean_type} security query for: "{request}"
        Complexity level: {complexity}
        
        {self._concise_instructions()}
        
        Structure your response as:
        
        **Query Purpose**: [Brief explanation]
        
        **Generated Query**:
        ```
        [The actual query code]
        ```
        
        **Key Components**: [Brief breakdown of main parts]
        **Expected Results**: [What the output shows]
        
        Keep it concise and beginner-friendly.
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
                analysis_type = st.selectbox("Analysis Type:", [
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
                
                selected_log_type = st.selectbox("Log Type:", list(sample_logs.keys()))
                st.info(f"{sample_logs[selected_log_type]}")
                
                # Analysis depth
                col1, col2 = st.columns(2)
                with col1:
                    analysis_depth = st.selectbox("Analysis Depth:", ["Quick Overview", "Detailed Analysis", "Deep Dive Investigation"])
                with col2:
                    include_recommendations = st.checkbox("Include Security Recommendations", value=True)
                
                # Action buttons  
                st.markdown("---")
                col1, col2, col3 = st.columns([2, 1, 1])
                
                with col1:
                    if st.button("Analyze Sample Logs", type="primary", use_container_width=True):
                        log_analysis = self.generate_log_analysis(selected_log_type, analysis_type, analysis_depth, include_recommendations)
                        self.chat_manager.add_message("assistant", log_analysis)
                        st.session_state.show_log_modal = False
                        st.success("Log analysis completed!")
                        st.rerun()
                
                with col2:
                    if st.button("Upload Custom"):
                        st.info("Custom log upload will be available in full version")
                
                with col3:
                    if st.button("Close"):
                        st.session_state.show_log_modal = False
                        st.rerun()
            
            st.markdown('</div></div>', unsafe_allow_html=True)
    
    def generate_log_analysis(self, log_type, analysis_type, depth, include_recommendations):
        """Generate comprehensive log analysis"""
        analysis_prompt = f"""
        Perform a {depth.lower()} security analysis of sample {log_type} focusing on {analysis_type}.
        
        {self._concise_instructions()}
        
        Structure the analysis as:
        
        **Log Analysis Summary**: [Overview with key metrics]
        **Security Findings**: [Main threats and anomalies]
        **Key Insights**: [Important conclusions]
        {f"**Recommendations**: [2-3 actionable items]" if include_recommendations else ""}
        
        Make it realistic with specific examples and actionable insights.
        """
        
        return self.gemini_client.generate_response(f"Analyze {log_type}", analysis_prompt)

    # ---------- ENHANCED: More targeted keyword trigger with username support ----------
    def _maybe_prepare_cards_from_prompt(self, prompt: str):
        text = prompt.lower()
        window = st.session_state.get("time_window_days", 7)
        
        # Check for failed login requests - show username table
        if (("failed" in text or "login" in text) and ("attempts" in text or "top" in text)):
            login_df = self._generate_failed_login_data(days=window, n_entries=15)
            st.session_state["insight_cards"] = {
                "type": "failed_logins",
                "data": login_df,
                "title": f"Last {window} days"
            }
        # Check for incident severity requests - show chart + IP table
        elif (("incident" in text or "incidents" in text) and "severity" in text):
            sev_df, ip_df = self._generate_sample_siem_data(days=window, n_ips=12)
            st.session_state["insight_cards"] = {
                "type": "incidents_severity", 
                "data": (sev_df, ip_df),
                "title": f"Last {window} days"
            }
        else:
            # Clear cards for other queries
            st.session_state["insight_cards"] = None
    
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

            # Render any visual insight cards relevant to the last prompt
            self._render_insight_cards()
            
            # Render all modals
            self.render_proactive_modal()
            self.render_query_modal() 
            self.render_log_modal()
            
            # Floating buttons (positioned before chat input)
            self.render_floating_buttons()
            
            # Chat input
            if prompt := st.chat_input("Ask for security insights, queries, or quick checks..."):
                # Add user message
                self.chat_manager.add_message("user", prompt)
                
                # Generate assistant response
                with st.spinner("🔍 Working..."):
                    siem_context = f"""
                    You are an expert SIEM (Security Information and Event Management) assistant.
                    
                    CORE EXPERTISE:
                    - Security Operations Center (SOC) workflows and procedures
                    - Advanced threat detection and incident response methodologies  
                    - Log analysis, correlation, and forensic investigation techniques
                    - Threat hunting, IOC analysis, and attribution methods
                    - Security query languages: KQL, Elasticsearch DSL, Splunk SPL
                    - MITRE ATT&CK framework and threat intelligence integration
                    
                    {self._concise_instructions()}
                    
                    RESPONSE GUIDELINES:
                    - If asked for sample data or tables (like "show me top 10 failed logins"), provide ONLY the sample data table with realistic corporate usernames
                    - Use usernames like: sarah.anderson, m.rodriguez, admin.david.clark, svc.security
                    - Do NOT include KQL queries, next steps, or recommendations unless specifically requested
                    - For other questions: provide actionable, technical guidance for security professionals
                    - Use clear sections with emojis for better readability when appropriate
                    - Keep responses focused and concise
                    """
                    
                    response = self.gemini_client.generate_response(prompt, siem_context)

                # Prepare insight cards if the message suggests visuals
                self._maybe_prepare_cards_from_prompt(prompt)
                    
                self.chat_manager.add_message("assistant", response)
                    
                st.rerun()
                
        except Exception as e:
            st.error(f"Error in chat interface: {str(e)}")
            st.info("Please refresh the page if the issue persists.")
