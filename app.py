import streamlit as st
from components.chat_interface import SIEMChatInterface
from utils.chat_manager import ChatManager
from datetime import datetime
import os

# Page configuration
st.set_page_config(
    page_title="SIEM Assistant MVP",
    page_icon="🛡️",  
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        'Get Help': 'https://github.com/your-repo/siem-assistant',
        'Report a bug': 'https://github.com/your-repo/siem-assistant/issues',
        'About': "# SIEM Assistant MVP\nAI-powered security analysis with proactive triage and educational features."
    }
)

# Initialize session state variables FIRST (before any other code)
def initialize_session_state():
    """Initialize all session state variables"""
    # Initialize chat system variables
    if "chat_sessions" not in st.session_state:
        st.session_state.chat_sessions = {}
    
    if "current_session_id" not in st.session_state:
        st.session_state.current_session_id = None
    
    # Initialize modal states
    if "show_proactive_modal" not in st.session_state:
        st.session_state.show_proactive_modal = False
    
    if "show_query_modal" not in st.session_state:
        st.session_state.show_query_modal = False
    
    if "show_log_modal" not in st.session_state:
        st.session_state.show_log_modal = False
    
    # Initialize page load time
    if 'page_load_time' not in st.session_state:
        st.session_state.page_load_time = datetime.now()

# Call initialization function FIRST
initialize_session_state()

# Custom CSS for enhanced styling
st.markdown("""
<style>
/* Global Styles */
.main {
    padding-top: 1rem;
}

/* Sidebar Enhancements */
.css-1d391kg {
    padding-top: 1rem;
    background: linear-gradient(180deg, #f8f9fa 0%, #e9ecef 100%);
}

.sidebar .sidebar-content {
    background: transparent;
}

/* Chat History Styling */
.chat-session-current {
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important;
    color: white !important;
    border: none !important;
    font-weight: 600 !important;
}

.chat-session-normal {
    background: rgba(255, 255, 255, 0.9) !important;
    border: 1px solid #e1e5e9 !important;
    color: #495057 !important;
    transition: all 0.3s ease !important;
}

.chat-session-normal:hover {
    background: rgba(102, 126, 234, 0.1) !important;
    border-color: #667eea !important;
    transform: translateX(4px) !important;
}

/* New Chat Button Styling */
.new-chat-button {
    background: linear-gradient(135deg, #28a745, #20c997) !important;
    color: white !important;
    border: none !important;
    font-weight: 600 !important;
    margin-bottom: 1rem !important;
}

/* Delete Button Styling */
.delete-button {
    background: rgba(220, 53, 69, 0.1) !important;
    color: #dc3545 !important;
    border: 1px solid rgba(220, 53, 69, 0.3) !important;
    border-radius: 50% !important;
    width: 35px !important;
    height: 35px !important;
    font-size: 12px !important;
    transition: all 0.3s ease !important;
}

.delete-button:hover {
    background: #dc3545 !important;
    color: white !important;
    transform: scale(1.1) !important;
}

/* Chat Message Styling */
.stChatMessage {
    padding: 0.75rem;
    margin: 0.5rem 0;
    border-radius: 12px;
    animation: fadeIn 0.5s ease-in;
}

@keyframes fadeIn {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}

/* Main Title Styling */
.main-title {
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    font-size: 2.5rem;
    font-weight: 700;
    margin-bottom: 0.5rem;
}

.main-subtitle {
    color: #6c757d;
    font-size: 1.1rem;
    font-weight: 400;
    margin-bottom: 2rem;
}

/* Sidebar Section Headers */
.sidebar-header {
    color: #495057;
    font-size: 1.1rem;
    font-weight: 600;
    margin: 1rem 0 0.5rem 0;
    padding-bottom: 0.5rem;
    border-bottom: 2px solid #e9ecef;
}

/* USP Cards */
.usp-card {
    background: rgba(255, 255, 255, 0.9);
    padding: 1rem;
    border-radius: 10px;
    border-left: 4px solid #667eea;
    margin: 0.5rem 0;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
}

.usp-title {
    font-weight: 600;
    color: #495057;
    margin-bottom: 0.5rem;
}

.usp-description {
    font-size: 0.9rem;
    color: #6c757d;
    line-height: 1.4;
}

/* Status Indicators */
.status-online {
    color: #28a745;
    font-weight: 600;
}

.status-indicator {
    display: inline-block;
    width: 8px;
    height: 8px;
    background: #28a745;
    border-radius: 50%;
    margin-right: 8px;
    animation: pulse 2s infinite;
}

@keyframes pulse {
    0% { opacity: 1; }
    50% { opacity: 0.5; }
    100% { opacity: 1; }
}

/* Session Meta Info */
.session-meta {
    font-size: 0.75rem;
    color: #6c757d;
    margin-top: 0.25rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.session-stats {
    display: flex;
    gap: 0.5rem;
    align-items: center;
}

/* Responsive Design */
@media (max-width: 768px) {
    .main-title {
        font-size: 2rem;
    }
    
    .floating-buttons {
        position: fixed !important;
        bottom: 80px !important;
        left: 10px !important;
        right: 10px !important;
    }
}

/* Loading States */
.loading-shimmer {
    background: linear-gradient(90deg, #f0f0f0 25%, #e0e0e0 50%, #f0f0f0 75%);
    background-size: 200% 100%;
    animation: shimmer 1.5s infinite;
}

@keyframes shimmer {
    0% { background-position: -200% 0; }
    100% { background-position: 200% 0; }
}

/* Scrollbar Styling */
.stChatFloatingInputContainer {
    border-top: 1px solid #e1e5e9;
    background: rgba(255, 255, 255, 0.95);
    backdrop-filter: blur(10px);
}

/* Session Count Badge */
.session-count {
    background: #667eea;
    color: white;
    font-size: 0.75rem;
    padding: 2px 6px;
    border-radius: 12px;
    font-weight: 600;
}
</style>
""", unsafe_allow_html=True)

# Initialize chat manager (after session state initialization)
def get_chat_manager():
    """Get or create chat manager instance"""
    if 'chat_manager' not in st.session_state:
        st.session_state.chat_manager = ChatManager()
    return st.session_state.chat_manager

chat_manager = get_chat_manager()

# Application header
st.markdown('<h1 class="main-title">🛡️ SIEM Assistant MVP</h1>', unsafe_allow_html=True)
st.markdown('<p class="main-subtitle">Intelligent Security Analysis with Proactive Triage & Educational Features</p>', unsafe_allow_html=True)

# Sidebar Configuration
with st.sidebar:
    # Status indicator
    st.markdown("""
    <div style="text-align: center; margin-bottom: 1rem;">
        <span class="status-indicator"></span>
        <span class="status-online">System Online</span>
    </div>
    """, unsafe_allow_html=True)
    
    # Chat History Section
    st.markdown('<div class="sidebar-header">💬 Chat History</div>', unsafe_allow_html=True)
    
    # New Chat button with enhanced styling
    col1, col2 = st.columns([3, 1])
    with col1:
        if st.button("➕ New Chat Session", type="primary", use_container_width=True, key="new_chat_main"):
            try:
                new_session_id = chat_manager.create_new_session()
                st.success(f"Created new chat session")
                st.rerun()
            except Exception as e:
                st.error(f"Error creating session: {str(e)}")
    
    with col2:
        # Session count badge - safely access chat_sessions
        session_count = len(st.session_state.chat_sessions) if st.session_state.chat_sessions else 0
        st.markdown(f'<div style="text-align: center; margin-top: 8px;"><span class="session-count">{session_count}</span></div>', unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Display chat sessions with enhanced UI
    try:
        sessions = chat_manager.get_sorted_sessions()
        
        if not sessions:
            st.info("No chat sessions yet. Create your first chat!")
        else:
            for i, session in enumerate(sessions):
                # Create session container
                session_container = st.container()
                
                with session_container:
                    # Session row with name and delete button
                    col1, col2 = st.columns([4, 1])
                    
                    with col1:
                        # Determine if this is the current session
                        is_current = session["id"] == st.session_state.current_session_id
                        
                        # Session button with conditional styling
                        button_key = f"session_{session['id']}"
                        button_label = f"{'🟢 ' if is_current else '💬 '}{session['name']}"
                        
                        if st.button(
                            button_label,
                            key=button_key,
                            disabled=is_current,
                            use_container_width=True,
                            help=f"Switch to this chat session (Created: {session['last_updated'].strftime('%H:%M')})"
                        ):
                            chat_manager.switch_session(session["id"])
                            st.success(f" Switched to: {session['name']}")
                            st.rerun()
                    
                    with col2:
                        # Delete button with confirmation
                        if len(sessions) > 1:  # Don't allow deleting the only session
                            confirm_key = f"confirm_delete_{session['id']}"
                            if st.button("🗑️", key=f"delete_{session['id']}", help="Delete this chat session"):
                                # Add confirmation state
                                if confirm_key not in st.session_state:
                                    st.session_state[confirm_key] = True
                                    st.warning("⚠️ Click delete again to confirm")
                                    st.rerun()
                                else:
                                    chat_manager.delete_session(session["id"])
                                    if confirm_key in st.session_state:
                                        del st.session_state[confirm_key]
                                    st.success("🗑️ Session deleted")
                                    st.rerun()
                        else:
                            st.button("🔒", disabled=True, help="Cannot delete the only session", key=f"locked_{session['id']}")
                    
                    # Session metadata
                    with st.container():
                        st.markdown(f"""
                        <div class="session-meta">
                            <div class="session-stats">
                                <span> {session['message_count']} msgs</span>
                                <span> {session['last_updated'].strftime('%H:%M')}</span>
                            </div>
                            {'<span style="color: #28a745; font-weight: 600;">● Active</span>' if is_current else ''}
                        </div>
                        """, unsafe_allow_html=True)
                    
                    st.markdown("---")
                    
    except Exception as e:
        st.error(f"Error displaying sessions: {str(e)}")
        st.info("Please refresh the page to reset the session state.")
    
    # USP Information Section
    st.markdown('<div class="sidebar-header">Features Overview</div>', unsafe_allow_html=True)
    
    # USP 1 Card
    st.markdown("""
    <div class="usp-card">
        <div class="usp-title"> USP 1: Proactive Triage</div>
        <div class="usp-description">
            Automated alert analysis that triggers immediately when high-severity security events occur, providing instant context and response recommendations.
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # USP 2 Card  
    st.markdown("""
    <div class="usp-card">
        <div class="usp-title"> USP 2: Glass Box Training</div>
        <div class="usp-description">
            Educational query generation with step-by-step explanations, helping analysts learn KQL, DSL, and security analysis techniques.
        </div>
    </div>
    """, unsafe_allow_html=True)
    
     # USP 3 Card  
    st.markdown("""
    <div class="usp-card">
        <div class="usp-title"> USP 3: Closed-Loop Wazuh Active Response</div>
        <div class="usp-description">
            Direct integration with Wazuh for real-time threat mitigation, allowing analysts to take immediate actions like blocking IPs or isolating hosts directly from the chat interface.
        </div>
    </div>
    """, unsafe_allow_html=True)

     # USP 4 Card  
    st.markdown("""
    <div class="usp-card">
        <div class="usp-title"> Conversational Dashboard Builder </div>
        <div class="usp-description">
            Analysts can create and save new Kibana visualizations conversationally, streamlining dashboard creation workflows.
        </div>
    </div>
    """, unsafe_allow_html=True)


    # Quick Stats Section
    st.markdown('<div class="sidebar-header">Session Stats</div>', unsafe_allow_html=True)
    
    try:
        if sessions:
            total_messages = sum(session['message_count'] for session in sessions)
            avg_messages = total_messages / len(sessions) if sessions else 0
            
            col1, col2 = st.columns(2)
            with col1:
                st.metric("Total Messages", total_messages, delta=None)
            with col2:
                st.metric("Avg per Session", f"{avg_messages:.1f}", delta=None)
        else:
            st.info("No statistics available yet.")
    except Exception as e:
        st.error(f"Error calculating stats: {str(e)}")
    
    # System Information
    st.markdown("---")
    st.markdown('<div class="sidebar-header"> System Info</div>', unsafe_allow_html=True)
    
    current_time = datetime.now().strftime("%H:%M:%S")
    st.markdown(f"""
    <div style="font-size: 0.8rem; color: #6c757d;">
        <div> Current Time: {current_time}</div>
        <div> AI Model: Gemini Pro</div>
        <div> Status: Ready</div>
        <div>Sessions: Auto-saved</div>
    </div>
    """, unsafe_allow_html=True)
    
    # Footer
    st.markdown("---")
    st.markdown("""
    <div style="text-align: center; font-size: 0.75rem; color: #6c757d; margin-top: 1rem;">
        <div><strong>SIEM Assistant MVP v1.1</strong></div>
        <div>Built with Streamlit & Gemini AI</div>
        <div style="margin-top: 0.5rem;">
            <span>Secure</span> • 
            <span>Fast</span> • 
            <span> Educational</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

# Main Content Area
try:
    # Initialize chat interface
    chat_interface = SIEMChatInterface()
    
    # Render the main chat interface
    chat_interface.render_chat()
    
    # Add quick action shortcuts at the bottom
    with st.expander(" Quick Actions & Shortcuts", expanded=False):
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.markdown("""
            **Alert Response**
            - High-severity simulation
            - Auto-triage analysis
            - Response recommendations
            """)
        
        with col2:
            st.markdown("""
            **Query Building**
            - KQL & DSL generation
            - Step-by-step learning
            - Performance optimization
            """)
        
        with col3:
            st.markdown("""
            **Log Analysis**
            - Event correlation
            - Pattern detection
            - Anomaly identification
            """)
        
        with col4:
            st.markdown("""
            **Learning Mode**
            - Beginner to expert levels
            - Interactive explanations
            - Best practice guidance
            """)
    
    # Hidden debug information (only show in development)
    if os.getenv("DEBUG_MODE", "false").lower() == "true":
        with st.expander(" Debug Information", expanded=False):
            debug_info = {
                "current_session": st.session_state.get('current_session_id', 'None'),
                "total_sessions": len(st.session_state.get('chat_sessions', {})),
                "session_keys": list(st.session_state.get('chat_sessions', {}).keys()),
                "timestamp": datetime.now().isoformat(),
                "session_state_keys": list(st.session_state.keys())
            }
            st.json(debug_info)

except Exception as e:
    st.error(f" Application Error: {str(e)}")
    st.info("🔄 Please refresh the page or contact support if the issue persists.")
    
    # Error details for debugging
    if os.getenv("DEBUG_MODE", "false").lower() == "true":
        st.exception(e)

# Optional: Add keyboard shortcuts hint
st.markdown("""
<div style="position: fixed; bottom: 10px; middle: 10px; background: rgba(0,0,0,0.8); color: white; padding: 5px 10px; border-radius: 15px; font-size: 0.7rem; z-index: 1000;">
    Press Ctrl+Enter to send message
</div>
""", unsafe_allow_html=True)