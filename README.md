# 🛡️ CyberGuard AI

**AI-powered cybersecurity platform — Access Controls & Threat Detection**
Built with React + Vite · Powered by Hugging Face Inference API

---

## What it does

- **Access Controls** — Zero-trust AI policy analyzer. Evaluates role, resource, permission & context to give ALLOW/DENY + risk rating
- **Threat Detection** — SOC-grade analyzer with MITRE ATT&CK mapping, containment playbooks, live alert feed

---

## Get a Hugging Face Token

1. Go to huggingface.co → Settings → Access Tokens
2. Create token with **"Make calls to Inference Providers"** permission
3. Paste it in the app's token field (starts with `hf_`)

---

## Run locally

```bash
git clone https://github.com/YOUR_USERNAME/cyberguard-ai
cd cyberguard-ai
npm install
npm run dev
# open http://localhost:5173
```

---

## Deploy — Netlify Drag & Drop (fastest, no account needed)

```bash
npm run build
```
Drag the `dist/` folder to: https://app.netlify.com/drop
You get a live shareable URL immediately.

---

## Deploy — GitHub + Netlify (auto-deploy on push)

1. Push repo to GitHub
2. netlify.com → Add site → Import from Git → select repo
3. Build command: `npm run build`  |  Publish dir: `dist`
4. Deploy → get `https://yoursite.netlify.app`

---

## Deploy — GitHub Pages

Add to vite.config.js:  `base: '/cyberguard-ai/'`

```bash
npm install --save-dev gh-pages
# add to package.json scripts:
# "deploy": "gh-pages -d dist"
npm run build && npm run deploy
```
Live at: `https://YOUR_USERNAME.github.io/cyberguard-ai/`

---

## API endpoint (updated July 2025)

Uses the new HF Inference Providers router:
`https://router.huggingface.co/v1/chat/completions`

The old `api-inference.huggingface.co` text-generation endpoint was deprecated for LLMs. This app uses the correct updated endpoint.

Model: `mistralai/Mistral-7B-Instruct-v0.3`

---

## Stack
React 18 · Vite · Pure CSS · Hugging Face Inference Providers
