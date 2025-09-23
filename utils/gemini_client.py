import os
import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv()

class GeminiClient:
    def __init__(self):
        api_key = os.getenv("GOOGLE_API_KEY")
        if not api_key:
            raise ValueError("GOOGLE_API_KEY not found in environment variables")
        
        genai.configure(api_key=api_key)
        
        # Use the current available Gemini model
        # Gemini 2.5 Flash is the recommended model for most use cases
        try:
            self.model = genai.GenerativeModel("gemini-2.5-flash")
        except Exception as e:
            # Fallback to other available models
            try:
                self.model = genai.GenerativeModel("gemini-1.5-flash")
            except Exception as e2:
                # If both fail, list available models
                models = genai.list_models()
                available_models = [m.name for m in models if 'generateContent' in m.supported_generation_methods]
                raise ValueError(f"Unable to initialize Gemini model. Available models: {available_models}")
        
    def generate_response(self, prompt, system_context=""):
        try:
            full_prompt = f"{system_context}\n\nUser Query: {prompt}"
            response = self.model.generate_content(full_prompt)
            return response.text
        except Exception as e:
            return f"Error generating response: {str(e)}"
    
    def explain_query(self, query, query_type="KQL"):
        explanation_prompt = f"""
        As a SIEM expert, explain this {query_type} query in simple terms for a junior analyst:
        
        Query: {query}
        
        Break down:
        1. What this query does
        2. Each component's purpose
        3. Why this approach was chosen
        4. Expected results format
        
        Use clear, educational language.
        """
        return self.generate_response(explanation_prompt)

    @staticmethod
    def list_available_models():
        """Helper method to list all available Gemini models"""
        try:
            models = genai.list_models()
            available_models = []
            for m in models:
                if 'generateContent' in m.supported_generation_methods:
                    available_models.append({
                        'name': m.name,
                        'display_name': m.display_name,
                        'description': getattr(m, 'description', 'No description available')
                    })
            return available_models
        except Exception as e:
            return f"Error listing models: {str(e)}"
