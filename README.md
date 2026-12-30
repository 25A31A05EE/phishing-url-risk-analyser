# Phishing URL Risk Analyzer

A minimal, full-stack web application that analyzes URLs for common phishing indicators, computes a risk score (0–100), and stores per-user scan history securely using Supabase Auth and PostgreSQL.

## Features
- **Secure Authentication:** Registration, login, protected routes, and logout via Supabase Auth.
- **URL Heuristic Analysis:** Detects missing HTTPS, raw IP addresses, excessive subdomains/hyphens, `@` redirection tricks, suspicious TLDs, and phishing keywords.
- **Persistent History:** PostgreSQL storage with Row Level Security (RLS) so users only see their own scans.
- **Minimal White-Theme UI:** Responsive React + Tailwind CSS dashboard.

## Tech Stack
- **Frontend:** React, Vite, Tailwind CSS, Lucide Icons
- **Backend:** Node.js, Express
- **Database & Auth:** Supabase (PostgreSQL + RLS)

## Setup Instructions

### 1. Supabase Setup
1. Create a new project on [Supabase](https://supabase.com).
2. Open the **SQL Editor** and run `database/schema.sql`.
3. Copy your **Project URL**, **Anon Key**, and **Service Role Key** from Project Settings → API.

### 2. Backend Setup
```bash
cd backend
npm install
cp .env.example .env
# Fill in SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in .env
npm run dev
