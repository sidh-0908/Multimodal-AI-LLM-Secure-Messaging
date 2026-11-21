# Multimodal AI-LLM for Secure Messaging

### A Privacy-Preserving Multimodal AI Framework for Evidence-Based Threat Detection in Unknown-Sender Messaging

A demonstration messaging platform that combines static file inspection, evidence extraction, cross-evidence verification and locally hosted Large Language Models (LLMs) to identify potentially suspicious messages and attachments received from unknown senders.

## 1. Project Overview

Multimodal AI-LLM for Secure Messaging is a research-oriented messaging application designed to demonstrate AI-assisted security analysis.

The system provides a WhatsApp-like messaging environment where users can register, manage contacts, exchange messages and share attachments.

When a user receives a message from an unknown sender, the application can initiate an analysis workflow. The system examines available message and attachment evidence, applies static security checks, performs cross-evidence verification and uses a locally hosted LLM to generate an explainable assessment.

The application is a standalone demonstration platform and is not integrated with official WhatsApp.

## 2. Key Features

- **User authentication:** Registration, login and authenticated application access.

- **Messaging workspace:** Contacts, conversations, message history and attachment sharing.

- **Unknown-sender analysis:** Automatic analysis is restricted to eligible incoming messages from unknown senders.

- **Multimodal attachment inspection:** Static inspection of supported documents, PDFs, spreadsheets, presentations, archives, images and other supported formats.

- **URL analysis:** Static examination of URL characteristics and suspicious indicators without visiting the destination.

- **Evidence extraction:** Collection of relevant indicators from message text and supported attachment content.

- **Cross-evidence verification:** Comparison of findings from multiple evidence sources.

- **Local LLM assessment:** Uses Ollama with Qwen3:4B as the default model.

- **Explainable results:** Presents findings, evidence, risk assessments and analysis explanations.

- **Analysis progress:** Displays processing stages for eligible messages.

- **Security reports:** Stores recipient-owned analysis reports with a 30-day retention period.

- **Privacy-conscious processing:** Uses local model inference rather than requiring a hosted LLM API for the default configuration.

## 3. System Architecture

The application consists of the following major components:

| Component | Technology | Responsibility |

|---|---|---|

| Frontend | React, TypeScript, Vite | User interface and messaging workspace |

| Backend | Python, FastAPI | Authentication, APIs and application logic |

| Database | SQLite | Users, contacts, messages, jobs and reports |

| AI engine | Python | File inspection and evidence processing |

| Local AI model | Ollama, Qwen3:4B | LLM-assisted security assessment |

| OCR | Tesseract, pytesseract | Text extraction from supported images and scanned documents |

### Analysis Workflow

1\. A user receives a message.

2\. The backend checks the recipient's contact relationship with the sender.

3\. Eligible unknown-sender messages are queued for analysis.

4\. The system performs URL detection and static attachment inspection.

5\. Evidence is extracted from available content.

6\. Independent evidence sources are cross-verified.

7\. The local LLM generates an assessment when available.

8\. Consistency validation checks the assessment against extracted evidence.

9\. The result and report are persisted in SQLite.

10\. The recipient can view the analysis result in the application.

## 4. Technology Stack

**Frontend**

- React 18

- TypeScript

- Vite

- React Router

- Tailwind CSS

- Lucide React

**Backend**

- Python 3.11.9

- FastAPI

- Uvicorn

- SQLite

- Python-JOSE

- Passlib and bcrypt

**AI and File Processing**

- Ollama

- Qwen3:4B

- PyMuPDF

- python-docx

- openpyxl

- python-pptx

- Pillow

- pytesseract

- py7zr

- rarfile

- Additional static inspection libraries

## 5. Supported File Analysis

The project includes static inspection and content extraction for supported file formats.

Examples include:

- PDF documents

- DOC and DOCX documents

- XLS and XLSX spreadsheets

- PPT and PPTX presentations

- ODT, ODS and ODP files

- RTF documents

- Supported archive formats

- Images using OCR

- Selected text and log formats

- Selected executable and binary formats

Actual parser coverage, extraction limits and unsupported cases vary by format.

See [Supported File Formats](docs/supported_file_formats.md) for detailed information.

## 6. System Requirements

- Windows environment (the documented setup targets Windows)

- Python 3.11.9

- Node.js and npm

- Ollama

- Qwen3:4B model

- Tesseract OCR installed and available through PATH

Some archive formats and legacy document formats require additional dependencies or external utilities. Refer to the setup documentation for details.

## 7. Installation and Setup

### Step 1: Clone the Repository

```powershell

git clone https://github.com/sidh-0908/Multimodal-AI-LLM-Secure-Messaging.git

cd Multimodal-AI-LLM-Secure-Messaging

```

### Step 2: Create the Python Environment

```powershell

py -3.11 -m venv backend\\venv

```

### Step 3: Install Backend Dependencies

```powershell

.\\backend\\venv\\Scripts\\python.exe -m pip install --upgrade pip

.\\backend\\venv\\Scripts\\python.exe -m pip install -r backend\\requirements.txt

```

### Step 4: Install Frontend Dependencies

```powershell

npm ci --prefix frontend

```

### Step 5: Install and Configure Tesseract

Install the Tesseract OCR application separately and ensure that `tesseract.exe` is available through the system PATH.

The Python `pytesseract` package is a wrapper and does not install the OCR application itself.

### Step 6: Start Ollama

Open a separate PowerShell window:

```powershell

ollama serve

```

Download the default model:

```powershell

ollama pull qwen3:4b

ollama list

```

### Step 7: Start the Backend

From the repository root:

```powershell

.\\backend\\venv\\Scripts\\python.exe -m uvicorn backend.main:app --reload

```

The backend normally runs at:

`http://127.0.0.1:8000`

### Step 8: Start the Frontend

Open another PowerShell window:

```powershell

Set-Location frontend

npm run dev

```

Open the local URL printed by Vite, normally:

`http://localhost:5173`

## 8. Running Tests

### Backend Tests

From the repository root:

```powershell

.\\backend\\venv\\Scripts\\python.exe -m unittest discover -s backend\\tests

```

### Frontend Type Checking

```powershell

cd frontend

npm run typecheck

```

### Frontend Tests

```powershell

npm test

```

### Frontend Linting

```powershell

npm run lint

```

### Production Build

```powershell

npm run build

```

## 9. Security and Privacy Considerations

- Automatic message analysis is restricted to eligible unknown-sender messages.

- Uploaded files are statically inspected and are not intentionally executed by the analysis pipeline.

- URL analysis does not visit, download or execute the destination.

- Analysis jobs and reports are associated with authenticated users.

- File access is subject to backend authorization checks.

- The default AI model runs locally through Ollama.

- Reports have a configured 30-day retention period.

- Unsupported, incomplete or partially inspected content must not be interpreted as proof that a file or message is safe.

The system is a research and demonstration application, not a replacement for antivirus software, endpoint protection or professional security auditing.

## 10. Project Documentation

Additional technical documentation is available in the `docs/` directory.

| Document | Description |

|---|---|

| [Setup Guide](docs/setup.md) | Installation and execution instructions |

| [Architecture and Data Flow](docs/ARCHITECTURE_AND_DATA_FLOW.md) | System components and processing workflow |

| [Supported File Formats](docs/supported_file_formats.md) | File parser coverage and limitations |

| [API Endpoint Inventory](docs/API_ENDPOINT_INVENTORY.md) | Backend API reference |

| [Database Schema](docs/DATABASE_SCHEMA_AND_RELATIONSHIPS.md) | Database tables and relationships |

| [Confidence Scoring Methodology](docs/confidence-scoring-methodology.md) | Confidence assessment methodology |

| [Test and Verification Report](docs/TEST_AND_VERIFICATION_REPORT.md) | Available testing and verification information |

## 11. Project Purpose

This project demonstrates how multimodal evidence extraction, static file inspection, cross-evidence verification and locally hosted LLMs can be combined to support explainable security analysis in a messaging environment.

It is intended for academic research, experimentation and educational demonstration.

## 12. Disclaimer

This software is developed as an academic project and research demonstration. Its security assessments are indicative and may be incomplete or incorrect. A low-risk result does not guarantee that a message, URL or attachment is safe.

Always exercise caution when interacting with unknown senders and untrusted files.

---

**Project:** Multimodal AI-LLM for Secure Messaging

**Repository:** [GitHub Project Repository](https://github.com/sidh-0908/Multimodal-AI-LLM-Secure-Messaging)
