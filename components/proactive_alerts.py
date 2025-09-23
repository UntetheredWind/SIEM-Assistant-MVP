import streamlit as st
import json
from datetime import datetime
from utils.gemini_client import GeminiClient
from utils.mock_data import MockDataGenerator

class ProactiveTriageAssistant:
    def __init__(self):
        self.gemini_client = GeminiClient()
        
    def simulate_alert_trigger(self):
        """Simulate a high-severity alert being triggered"""
        alerts = MockDataGenerator.generate_sample_alerts()
        high_severity_alerts = [alert for alert in alerts if alert["rule_level"] > 12]
        
        if high_severity_alerts:
            return high_severity_alerts[0]
        return None
    
    def run_triage_playbook(self, alert):
        """Simulate running automated triage queries"""
        triage_context = f"""
        You are a SIEM assistant that has automatically detected a high-severity alert.
        
        Alert Details:
        - ID: {alert['id']}
        - Title: {alert['title']}
        - Source IP: {alert['source_ip']}
        - Severity: {alert['severity']}
        - Time: {alert['timestamp']}
        
        Simulate running these triage steps and provide realistic results:
        1. Check if source IP is a repeat offender
        2. Analyze traffic patterns from this IP
        3. Cross-reference with threat intelligence
        4. Suggest immediate actions
        
        Format as a clear, actionable summary for the analyst.
        """
        
        return self.gemini_client.generate_response("Analyze this alert", triage_context)
    
    def render_proactive_alert(self):
        st.subheader("🚨 USP 1: Proactive Triage Assistant")
        
        if st.button("Simulate High-Severity Alert", type="primary"):
            alert = self.simulate_alert_trigger()
            if alert:
                st.session_state['current_alert'] = alert
                st.session_state['triage_complete'] = False
        
        if 'current_alert' in st.session_state and not st.session_state.get('triage_complete', False):
            alert = st.session_state['current_alert']
            
            # Show alert details
            col1, col2 = st.columns([2, 1])
            with col1:
                st.error(f"**Alert {alert['id']}**: {alert['title']}")
                st.write(f"**Source IP**: {alert['source_ip']}")
                st.write(f"**Severity**: {alert['severity']}")
                
            with col2:
                if st.button("Run Auto-Triage"):
                    with st.spinner("Running automated triage playbook..."):
                        triage_results = self.run_triage_playbook(alert)
                        st.session_state['triage_results'] = triage_results
                        st.session_state['triage_complete'] = True
                        st.rerun()
        
        if st.session_state.get('triage_complete', False):
            st.success("✅ Automated triage complete!")
            st.write("**Triage Results:**")
            st.write(st.session_state.get('triage_results', ''))
            
            col1, col2, col3 = st.columns(3)
            with col1:
                if st.button("Block IP"):
                    st.success("IP blocked via Wazuh Active Response")
            with col2:
                if st.button("Investigate Further"):
                    st.info("Investigation workflow initiated")
            with col3:
                if st.button("Mark as False Positive"):
                    st.warning("Alert marked as false positive")
