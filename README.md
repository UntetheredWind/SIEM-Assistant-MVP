# 🛡️ SIEM Assistant MVP - Intelligent Security Analysis Platform



**Live Demo:** [https://untetheredwind-seim-mvp.streamlit.app/](https://untetheredwind-seim-mvp.streamlit.app/)

## 🎯 Project Overview

This MVP demonstrates an innovative conversational SIEM assistant designed for **SIH 2025 Problem Statement PS-25173**. Built with Streamlit and Google Gemini API, it showcases two groundbreaking Unique Selling Propositions (USPs) that differentiate it from traditional SIEM query tools.

### 🚀 Key USPs Implemented

#### USP 1: Proactive Triage \& Enrichment Assistant

- **Innovation**: Automatically triggers when high-severity alerts are detected (rule level > 12)
- **Value**: Runs pre-defined triage playbooks in the background before analyst investigation
- **Impact**: Saves 5-10 minutes per investigation, directly improving Mean Time to Respond (MTTR)


#### USP 2: Glass Box Analyst Training Engine

- **Innovation**: Explains generated KQL/DSL queries in educational detail
- **Value**: Transforms the tool from just query generation to analyst skill development
- **Impact**: Builds team capability while providing transparent, trustworthy results


## 🏗️ Architecture \& Components

### Frontend (Streamlit)

- **Chat Interface**: Conversational security analysis with context retention
- **Proactive Alerts**: Simulated high-severity alert detection and auto-triage
- **Query Explainer**: Educational breakdown of KQL/Elasticsearch DSL queries
- **Debug Tools**: Model availability and configuration diagnostics


### Backend (Python + Gemini API)

- **Gemini Client**: Intelligent response generation using Google's latest models
- **Mock Data Generator**: Realistic security alert simulation
- **Context Management**: Multi-turn conversation handling
- **Error Handling**: Graceful fallbacks and user-friendly error messages


## 🛠️ Technology Stack

- **Frontend**: Streamlit 1.35+
- **AI Engine**: Google Generative AI (Gemini 2.5 Flash)
- **Language**: Python 3.8+
- **Dependency Management**: uv (modern Python packaging)
- **Environment**: Docker-ready configuration


## 📁 Project Structure

```
siem-assistant-mvp/
├── .env                          # Environment variables
├── app.py                        # Main Streamlit application
├── components/
│   ├── chat_interface.py         # Conversational chat UI
│   ├── proactive_alerts.py       # USP 1: Auto-triage system
│   └── query_explainer.py        # USP 2: Educational query analysis
├── utils/
│   ├── gemini_client.py          # AI client with model fallbacks
│   └── mock_data.py              # Security data simulation
└── requirements.txt              # Dependencies
```


## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- Google AI Studio API Key ([Get one here](https://aistudio.google.com/app/apikey))
- uv package manager


### Installation

1. **Clone and setup**
```bash
git clone <repository-url>
cd siem-assistant-mvp
uv init .
```

2. **Install dependencies**
```bash
uv add streamlit google-generativeai python-dotenv pandas plotly requests
```

3. **Configure environment**
```bash
echo "GOOGLE_API_KEY=your_api_key_here" > .env
```

4. **Run the application**
```bash
uv run streamlit run app.py
```


## 🎮 Features Demonstration

### 1. Proactive Triage Assistant

- Click "Simulate High-Severity Alert" to trigger automated analysis
- Watch as the system runs background triage queries
- Review contextual intelligence and suggested actions
- Experience proactive incident response workflow


### 2. Query Explainer Engine

- Select query type (KQL or Elasticsearch DSL)
- Choose from security scenarios or create custom requests
- Generate realistic security queries
- Click "Explain This Query" for educational breakdowns


### 3. Interactive Chat

- Natural language security analysis
- Context-aware conversations
- SIEM-focused intelligent responses
- Multi-turn investigation support


## 🎯 Problem Statement Alignment

**PS-25173 Requirements Met:**

- ✅ Natural language to KQL/DSL translation
- ✅ Multi-turn conversational context
- ✅ Educational query explanations
- ✅ Proactive security analysis
- ✅ Streamlit-based user interface
- ✅ No SIEM core modifications required

**Future Integration Points:**

- Elasticsearch/Wazuh API connectors
- Real-time alert streaming
- Active response capabilities
- Production deployment architecture


## 🔄 Development Roadmap

### Phase 1: MVP (Current) ✅

- Streamlit frontend with Gemini API
- USP 1 \& 2 demonstration
- Mock data and simulated workflows


### Phase 2: SIEM Integration (Planned)

- Elasticsearch connector implementation
- Wazuh API integration
- Real alert processing
- Live query execution


### Phase 3: Production Features (Planned)

- USP 3: Closed-loop response actions
- Advanced context management
- Automated report generation
- Enterprise security controls


## 🏆 Competitive Advantages

1. **Proactive vs Reactive**: Unlike passive Q\&A tools, our assistant actively helps during critical alerts
2. **Educational Focus**: Builds analyst skills while providing answers, creating long-term value
3. **Transparent AI**: "Glass box" approach builds trust through explainable query generation
4. **SIEM-Native**: Purpose-built for Elastic/Wazuh ecosystems with deep integration planning

## 🤝 Contributing

This MVP serves as the foundation for a complete SIEM assistant solution. Key areas for contribution:

- Enhanced query templates
- Additional security scenarios
- UI/UX improvements
- Integration connectors


## 📜 License

This project is developed for SIH 2025 competition purposes.

## 🙋‍♂️ Support

For questions about implementation or deployment:

- Check the Debug page in the application
- Review error logs in the Streamlit interface
- Ensure proper API key configuration

***

**Built for SIH 2025 | Problem Statement PS-25173**
*Transforming Security Operations through Intelligent Automation*