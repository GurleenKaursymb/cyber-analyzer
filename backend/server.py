
import tempfile
import os
import traceback
import json

from typing import List

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from openai import AsyncOpenAI

from agents import (
    Agent,
    Runner,
    trace,
    OpenAIChatCompletionsModel,
    set_tracing_disabled,
)

from context import (
    SECURITY_RESEARCHER_INSTRUCTIONS,
    get_analysis_prompt,
    enhance_summary,
)

from mcp_servers import create_semgrep_server


# ==========================================
# Environment Configuration
# ==========================================

load_dotenv(override=True)


# ==========================================
# Groq Configuration
# ==========================================

groq_client = AsyncOpenAI(
    api_key=os.getenv("GROQ_API_KEY"),
    base_url="https://api.groq.com/openai/v1",
)

set_tracing_disabled(True)

groq_model = OpenAIChatCompletionsModel(
    model="openai/gpt-oss-120b",
    openai_client=groq_client,
)


# ==========================================
# FastAPI Application
# ==========================================

app = FastAPI(title="Cybersecurity Analyzer API")


# ==========================================
# CORS Configuration
# ==========================================

cors_origins = [
    "http://localhost:3000",
    "http://frontend:3000",
]

if os.getenv("ENVIRONMENT") == "production":
    cors_origins.append("*")


app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==========================================
# Request Models
# ==========================================

class AnalyzeRequest(BaseModel):
    code: str


# ==========================================
# Security Report Models
# ==========================================

class SecurityIssue(BaseModel):
    title: str = Field(
        description="Brief title of the security vulnerability"
    )

    description: str = Field(
        description="Detailed description of the security issue and its potential impact"
    )

    code: str = Field(
        description="The specific vulnerable code snippet that demonstrates the issue"
    )

    fix: str = Field(
        description="Recommended code fix or mitigation strategy"
    )

    cvss_score: float = Field(
        description="CVSS score from 0.0 to 10.0 representing severity"
    )

    severity: str = Field(
        description="Severity level: critical, high, medium, or low"
    )


class SecurityReport(BaseModel):
    summary: str = Field(
        description="Executive summary of the security analysis"
    )

    issues: List[SecurityIssue] = Field(
        description="List of identified security vulnerabilities"
    )


# ==========================================
# Validation
# ==========================================

def validate_request(request: AnalyzeRequest) -> None:
    """Validate the analysis request."""

    if not request.code.strip():
        raise HTTPException(
            status_code=400,
            detail="No code provided for analysis",
        )


def check_api_keys() -> None:
    """Verify required API keys are configured."""

    if not os.getenv("GROQ_API_KEY"):
        raise HTTPException(
            status_code=500,
            detail="Groq API key not configured",
        )


# ==========================================
# Security Analysis Workflow
# ==========================================

async def run_security_analysis(code: str) -> SecurityReport:
    """
    Run Semgrep-assisted security analysis,
    then convert the findings into a structured report.
    """

    with trace("Security Researcher"):

        # --------------------------------------
        # Step 1: Semgrep-assisted analysis
        # --------------------------------------

        async with create_semgrep_server() as semgrep:

            analysis_agent = Agent(
                name="Security Researcher",
                instructions=SECURITY_RESEARCHER_INSTRUCTIONS,
                model=groq_model,
                mcp_servers=[semgrep],
            )

            temp_path = None

            try:
                # Create temporary Python file for Semgrep
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".py",
                    delete=False,
                    encoding="utf-8",
                ) as temp:

                    temp.write(code)
                    temp_path = temp.name

                # Run the first agent with Semgrep MCP tools
                analysis_result = await Runner.run(
                    analysis_agent,
                    input=get_analysis_prompt(code, temp_path),
                )

                findings = analysis_result.final_output

            finally:
                # Delete temporary file
                if temp_path:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass

        # --------------------------------------
        # Step 2: Generate report as plain text
        # --------------------------------------

        report_agent = Agent(
            name="Security Report Formatter",
            instructions=(
                "You are a cybersecurity report formatter. "
                "Convert the supplied code and security findings "
                "into a cybersecurity report. "
                "Only include vulnerabilities supported by the findings. "
                "Do not invent vulnerabilities. "
                "Return ONLY valid JSON. No markdown fences or extra text. "
                "The JSON must have this exact structure: "
                '{"summary": "brief executive summary", '
                '"issues": [{"title": "vulnerability title", '
                '"description": "details and impact", '
                '"code": "vulnerable code snippet", '
                '"fix": "recommended fix", '
                '"cvss_score": 7.5, '
                '"severity": "high"}]}. '
                "CVSS scores must be between 0.0 and 10.0. "
                "Severity must be critical, high, medium, or low."
            ),
            model=groq_model,
        )

        report_result = await Runner.run(
            report_agent,
            input=(
                "Create the JSON security report from these findings.\n\n"
                f"CODE:\n{code}\n\n"
                f"SECURITY FINDINGS:\n{findings}"
            ),
        )

        # --------------------------------------
        # Step 3: Parse JSON from model response
        # --------------------------------------

        report_text = report_result.final_output.strip()

        # Remove markdown fences if the model adds them
        if report_text.startswith("```"):
            report_text = report_text.replace("```json", "", 1)
            report_text = report_text.replace("```", "").strip()

        report_data = json.loads(report_text)

        report = SecurityReport(**report_data)

        # --------------------------------------
        # Step 4: Sort by CVSS score
        # --------------------------------------

        report.issues.sort(
            key=lambda issue: issue.cvss_score,
            reverse=True,
        )

        return report


# ==========================================
# Response Formatting
# ==========================================

def format_analysis_response(
    code: str,
    report: SecurityReport,
) -> SecurityReport:
    """Format the final analysis response."""

    enhanced_summary = enhance_summary(
        len(code),
        report.summary,
    )

    return SecurityReport(
        summary=enhanced_summary,
        issues=report.issues,
    )


# ==========================================
# API Endpoint
# ==========================================

@app.post(
    "/api/analyze",
    response_model=SecurityReport,
)
async def analyze_code(
    request: AnalyzeRequest,
) -> SecurityReport:
    """
    Analyze Python code for security vulnerabilities
    using Groq and Semgrep.
    """

    validate_request(request)
    check_api_keys()

    try:
        report = await run_security_analysis(
            request.code
        )

        return format_analysis_response(
            request.code,
            report,
        )

    except Exception as e:
        traceback.print_exc()

        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(e)}",
        )


# ==========================================
# Health Endpoint
# ==========================================

@app.get("/health")
async def health():
    return {
        "message": "Cybersecurity Analyzer API"
    }


# ==========================================
# Static Files
# ==========================================

if os.path.exists("static"):
    app.mount(
        "/",
        StaticFiles(
            directory="static",
            html=True,
        ),
        name="static",
    )


# ==========================================
# Run Server
# ==========================================

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
    )
