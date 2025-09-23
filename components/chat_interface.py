import streamlit as st
from utils.gemini_client import GeminiClient

class SIEMChatInterface:
    def __init__(self):
        self.gemini_client = GeminiClient()
        
    def render_chat(self):
        st.subheader("💬 SIEM Assistant Chat")
        
        # Initialize chat history
        if "chat_messages" not in st.session_state:
            st.session_state.chat_messages = [
                {"role": "assistant", "content": "Hello! I'm your SIEM assistant. I can help with security analysis, query generation, and incident investigation. How can I assist you today?"}
            ]
        
        # Display chat history
        for message in st.session_state.chat_messages:
            with st.chat_message(message["role"]):
                st.write(message["content"])
        
        # Chat input
        if prompt := st.chat_input("Ask me about security analysis..."):
            # Add user message
            st.session_state.chat_messages.append({"role": "user", "content": prompt})
            
            with st.chat_message("user"):
                st.write(prompt)
            
            # Generate assistant response
            with st.chat_message("assistant"):
                with st.spinner("Analyzing..."):
                    siem_context = """
                    You are a specialized SIEM (Security Information and Event Management) assistant.
                    Help with:
                    - Security log analysis
                    - Threat detection queries
                    - Incident investigation
                    - KQL and Elasticsearch DSL queries
                    - Security best practices
                    
                    Be practical, technical, and security-focused in your responses.
                    """
                    
                    response = self.gemini_client.generate_response(prompt, siem_context)
                    st.write(response)
                    
            # Add assistant response to history
            st.session_state.chat_messages.append({"role": "assistant", "content": response})
