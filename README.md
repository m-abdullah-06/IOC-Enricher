# 🛡️ IOC Enricher

<div align="center">
  <p><strong>A blazingly fast, AI-powered Threat Intelligence Dashboard.</strong></p>
  <p>Paste an IP, domain, or file hash and get instant, synthesized threat intelligence from premium sources.</p>
</div>

---

## 🚀 Features

- **Automated Detection:** Instantly auto-detects IOC type (IP, domain, MD5/SHA1/SHA256).
- **Parallel Intelligence:** Queries VirusTotal, AbuseIPDB, and MalwareBazaar simultaneously.
- **AI Synthesis:** Leverages **Groq (llama-3.1-8b-instant)** to generate an instant, human-readable analyst summary.
- **Premium UI:** A sleek, glassmorphic aesthetic built with Tailwind CSS, Lucide icons, and custom micro-animations.
- **One-Click Reporting:** Instantly copy a formatted markdown summary for your incident tickets or case notes.

## 🛠️ Tech Stack

### Frontend
- **Framework:** [Next.js](https://nextjs.org/) (App Router)
- **Styling:** [Tailwind CSS](https://tailwindcss.com/)
- **Icons:** [Lucide React](https://lucide.dev/)
- **Typography:** Space Grotesk & JetBrains Mono

### Backend
- **Framework:** [FastAPI](https://fastapi.tiangolo.com/) + Python
- **AI Integration:** [Groq API](https://groq.com/)
- **HTTP Client:** `httpx` for fast, asynchronous API requests

---

## ⚙️ Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/m-abdullah-06/ioc-enricher.git
cd ioc-enricher
```

### 2. Backend Setup
Navigate to the backend directory, install the Python dependencies, and set up your environment variables.
```bash
cd backend
pip install -r requirements.txt
cp .env.example .env
```

You will need the following API keys in your `.env` file:
- `VIRUSTOTAL_API_KEY`: [Get it here](https://www.virustotal.com/gui/join-us)
- `ABUSEIPDB_API_KEY`: [Get it here](https://www.abuseipdb.com/register)
- `GROQ_API_KEY`: [Get it here](https://console.groq.com)

Start the FastAPI server:
```bash
uvicorn main:app --reload --port 8000
```

### 3. Frontend Setup
Open a new terminal window, navigate to the frontend directory, and install the Node dependencies.
```bash
cd frontend
npm install
```

Set up your frontend environment variables to point to the local FastAPI server:
```bash
echo "NEXT_PUBLIC_API_URL=http://localhost:8000" > .env
```

Start the Next.js development server:
```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser to see the dashboard!

---

## 👨‍💻 Author

Built as a portfolio project demonstrating modern full-stack development and SOC analyst workflows.

**Muhammad Abdullah**  
- GitHub: [@m-abdullah-06](https://github.com/m-abdullah-06)
