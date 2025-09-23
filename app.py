import streamlit as st
from components.chat_interface import SIEMChatInterface
from components.proactive_alerts import ProactiveTriageAssistant
from components.query_explainer import QueryExplainerEngine

# Page configuration
st.set_page_config(
    page_title="SIEM Assistant MVP",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Title and description
st.title("🛡️ SIEM Assistant MVP")
st.markdown("**Intelligent Security Analysis with Proactive Triage & Training**")

# Sidebar navigation
st.sidebar.title("Navigation")
page = st.sidebar.selectbox(
    "Select Feature:",
    ["Chat Interface", "Proactive Triage (USP 1)", "Query Explainer (USP 2)", "About"]
)

# Initialize components
chat_interface = SIEMChatInterface()
proactive_alerts = ProactiveTriageAssistant()
query_explainer = QueryExplainerEngine()

# Page routing
if page == "Chat Interface":
    chat_interface.render_chat()
    
elif page == "Proactive Triage (USP 1)":
    st.markdown("### Automated Alert Response System")
    st.write("This demonstrates proactive alert analysis that runs automatically when high-severity alerts are detected.")
    proactive_alerts.render_proactive_alert()
    
elif page == "Query Explainer (USP 2)":
    st.markdown("### Educational Query Analysis")
    st.write("Learn how security queries work with detailed explanations of generated KQL and Elasticsearch DSL.")
    query_explainer.render_query_explainer()
    
elif page == "About":
    st.markdown("### About This MVP")
    st.write("""
    This MVP demonstrates two key USPs:
    
    **USP 1 - Proactive Triage Assistant:**
    - Automatically triggers when high-severity alerts occur
    - Runs background analysis before analyst investigation
    - Provides immediate context and suggested actions
    
    **USP 2 - Glass Box Training Engine:**
    - Generates realistic security queries (KQL/DSL)
    - Explains query components in educational detail
    - Helps junior analysts learn query construction
    
    Built with Streamlit and Google Gemini API for intelligent analysis.
    """)
    
    st.sidebar.markdown("---")
    st.sidebar.info("💡 **Next Steps:** Integrate real SIEM APIs (Elastic/Wazuh) for production deployment")

# Footer
st.sidebar.markdown("---")
st.sidebar.caption("SIEM Assistant MVP v1.0")
