import { useState, useRef } from 'react'

const HF_ENDPOINT = 'https://router.huggingface.co/v1/chat/completions'
const MODEL = 'Qwen/Qwen2.5-72B-Instruct'

const ACCESS_PRESETS = {
  'admin-prod': {
    role: 'Admin', resource: 'Production database', permission: 'Delete',
    context: 'Outside business hours',
    notes: 'Bulk delete of 50,000+ records requested at 2:30am from an unrecognized IP address in a foreign country.'
  },
  'contractor-pii': {
    role: 'Contractor', resource: 'Customer PII data', permission: 'Export / download',
    context: 'Normal business hours',
    notes: "Contractor's engagement ends today. They are requesting a full export of the entire customer dataset (2.3M records)."
  },
  'dev-secrets': {
    role: 'Developer', resource: 'API keys / secrets', permission: 'Read',
    context: 'Foreign location',
    notes: 'Developer account accessing the secrets vault from a country they have never connected from before. New device fingerprint detected.'
  },
  'guest-admin': {
    role: 'Guest', resource: 'Admin dashboard', permission: 'Admin / manage',
    context: 'Remote / VPN',
    notes: 'Unverified guest account requesting full admin panel access via VPN. No approval workflow initiated.'
  }
}

const THREAT_PRESETS = {
  phish: {
    category: 'Phishing / social engineering',
    indicators: `CEO received email from ceo@comp4ny.com (note digit 4 instead of 'a').
Email requests urgent wire transfer of $48,000.
Contains link to docusign-secure.phishingdomain.xyz.
3 employees already clicked the link.
Sending IP: 185.220.101.47 (known Tor exit node).`
  },
  sqli: {
    category: 'SQL injection',
    indicators: `WAF logs — 847 requests in 4 minutes from 203.0.113.42:
GET /login?user=admin'--&pass=x HTTP/1.1
GET /login?user=1' OR '1'='1 HTTP/1.1
GET /products?id=1 UNION SELECT username,password,3 FROM users--
Response times spiking (500–2000ms vs normal 40ms).
DB CPU at 94%.`
  },
  ransomware: {
    category: 'Ransomware behavior',
    indicators: `EDR alert: explorer.exe → cmd.exe → vssadmin delete shadows /all
12,000 files renamed to .encrypted extension in 3 minutes.
Shadow copies deleted on 6 endpoints.
Outbound HTTPS to 185.220.101.47:443 every 30s (C2 beaconing).
Lateral movement detected: workstation-04 → server-prod-02 via SMB.`
  },
  insider: {
    category: 'Insider threat',
    indicators: `DLP alert: Employee accessed 3,200 customer records in 2 hours (normal: ~50/day).
Attempted USB copy — blocked and logged.
Attempted to email compressed archive to personal Gmail — blocked.
Employee submitted resignation letter yesterday.
Access pattern shows off-hours activity at 11pm for past 3 nights.`
  }
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>
  )
}

function LockIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="11" width="18" height="11" rx="2"/>
      <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
    </svg>
  )
}

function AlertIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
      <line x1="12" y1="9" x2="12" y2="13"/>
      <line x1="12" y1="17" x2="12.01" y2="17"/>
    </svg>
  )
}

function InfoIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" width="14" height="14">
      <circle cx="12" cy="12" r="10"/>
      <path d="M12 8v4M12 16h.01"/>
    </svg>
  )
}

function SendIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <line x1="22" y1="2" x2="11" y2="13"/>
      <polygon points="22 2 15 22 11 13 2 9 22 2"/>
    </svg>
  )
}

function TrashIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/>
      <path d="M10 11v6M14 11v6M9 6V4h6v2"/>
    </svg>
  )
}

export default function App() {
  const [activeTab, setActiveTab] = useState('access')
  const [token, setToken] = useState('')
  const [tokenSaved, setTokenSaved] = useState(false)

  // Access control state
  const [acRole, setAcRole] = useState('Admin')
  const [acResource, setAcResource] = useState('Production database')
  const [acPerm, setAcPerm] = useState('Read')
  const [acContext, setAcContext] = useState('Normal business hours')
  const [acNotes, setAcNotes] = useState('')
  const [acResponse, setAcResponse] = useState('')
  const [acLoading, setAcLoading] = useState(false)

  // Threat state
  const [thCat, setThCat] = useState('Phishing / social engineering')
  const [thIndicators, setThIndicators] = useState('')
  const [thResponse, setThResponse] = useState('')
  const [thLoading, setThLoading] = useState(false)
  const [riskScore, setRiskScore] = useState(null)
  const [xaiExplanation, setXaiExplanation] = useState(null)

  // Alert log
  const [alerts, setAlerts] = useState([
    { time: '09:14:22', msg: 'Multiple failed SSH logins — 192.168.1.44 → prod-server-01', sev: 'Medium' },
    { time: '09:08:05', msg: 'Anomalous outbound traffic to 45.33.32.156 on port 4444', sev: 'High' },
    { time: '08:51:37', msg: 'Contractor accessed PII dataset outside working hours', sev: 'Medium' },
    { time: '08:33:10', msg: 'New admin account created without approval workflow', sev: 'High' },
  ])

  const [analysisCount, setAnalysisCount] = useState(0)
  const [threatsBlocked, setThreatsBlocked] = useState(14)

  function saveToken() {
    setTokenSaved(true)
    setTimeout(() => setTokenSaved(false), 2000)
  }

  async function callHF(systemPrompt, userMsg) {
    if (!token) return 'Please enter your Hugging Face API token above first.'
    const res = await fetch(HF_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
      },
      body: JSON.stringify({
        model: MODEL,
        max_tokens: 600,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userMsg }
        ]
      })
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error(err.error?.message || `API error ${res.status}`)
    }
    const data = await res.json()
    return data.choices?.[0]?.message?.content || 'No response returned.'
  }

  async function analyzeAccess() {
    setAcLoading(true)
    setAcResponse(null)
    try {
      const system = `You are a cybersecurity access control expert applying zero-trust and least-privilege principles. For each access request provide:
1. DECISION: ALLOW or DENY (bold)
2. RISK LEVEL: Low / Medium / High / Critical
3. KEY CONCERNS: specific red flags
4. RECOMMENDATION: mitigation controls if allowing, alternative access if denying
Be concise, direct, and actionable.`
      const user = `Access request:
- Role: ${acRole}
- Resource: ${acResource}
- Permission: ${acPerm}
- Context: ${acContext}
${acNotes ? `- Notes: ${acNotes}` : ''}`
      const result = await callHF(system, user)
      setAcResponse(result)
      setAnalysisCount(c => c + 1)
    } catch (e) {
      setAcResponse(`Error: ${e.message}\n\nEnsure your token has "Make calls to Inference Providers" permission.`)
    }
    setAcLoading(false)
  }

  function parseRiskFromAI(text) {
    const scoreMatch = text.match(/risk\s*score[:\s]+(\d{1,3})/i)
    if (scoreMatch) {
      const s = Math.min(100, Math.max(1, parseInt(scoreMatch[1])))
      if (s >= 80) return { score: s, sev: 'Critical' }
      if (s >= 60) return { score: s, sev: 'High' }
      if (s >= 35) return { score: s, sev: 'Medium' }
      return { score: s, sev: 'Low' }
    }
    if (text.match(/severity[:\s]+critical/i)) return { score: 92, sev: 'Critical' }
    if (text.match(/severity[:\s]+high/i)) return { score: 74, sev: 'High' }
    if (text.match(/severity[:\s]+medium/i)) return { score: 48, sev: 'Medium' }
    return { score: 20, sev: 'Low' }
  }

  function parseXAI(text) {
    const xaiMatch = text.match(/XAI EXPLANATION:(.*?)(?=\n\n|\n1\.|$)/is)
    if (xaiMatch) return xaiMatch[1].trim()
    return null
  }

  async function analyzeThreat() {
    setThLoading(true)
    setThResponse(null)
    setRiskScore(null)
    setXaiExplanation(null)
    try {
      const system = `You are a senior SOC analyst and threat intelligence expert. Analyze ONLY the evidence provided — do not invent context.

Structure your response EXACTLY like this:

RISK SCORE: [number 1-100, based purely on evidence]
SEVERITY: [Low / Medium / High / Critical]

XAI EXPLANATION: [2-4 sentences explaining WHY you chose that exact score. Quote the specific indicator(s) that most influenced your decision. If SPF/DKIM/DMARC pass, say so and explain how that lowered the score. If a Tor exit node or known malicious IP is present, say so and explain how that raised the score. Be explicit about each factor.]

1. THREAT CLASSIFICATION & MITRE ATT&CK TTPs
2. IMMEDIATE CONTAINMENT (first 15 minutes)
3. INVESTIGATION STEPS
4. REMEDIATION
5. PREVENTION (long-term)

Base score entirely on the indicators. Do not assume severity from the category name alone.`
      const user = `Threat category: ${thCat}
${thIndicators ? "Indicators / logs:\n" + thIndicators : 'No indicators provided. Assign a baseline score for this category type and note that no evidence was given.'}`
      const result = await callHF(system, user)
      const parsed = parseRiskFromAI(result)
      const xai = parseXAI(result)
      // Strip XAI block from main response so it shows separately
      const cleanResponse = result.replace(/XAI EXPLANATION:.*?(?=\n\n|\n1\.)/is, '').trim()
      setThResponse(cleanResponse)
      setRiskScore(parsed)
      setXaiExplanation(xai)
      setAnalysisCount(c => c + 1)
      setThreatsBlocked(c => c + 1)
      const now = new Date()
      const time = now.toTimeString().slice(0, 8)
      setAlerts(prev => [{ time, msg: `AI analyzed: ${thCat}`, sev: parsed.sev }, ...prev.slice(0, 9)])
    } catch (e) {
      setThResponse(`Error: ${e.message}`)
    }
    setThLoading(false)
  }

  function loadAccessPreset(key) {
    const p = ACCESS_PRESETS[key]
    setAcRole(p.role); setAcResource(p.resource)
    setAcPerm(p.permission); setAcContext(p.context); setAcNotes(p.notes)
  }

  function loadThreatPreset(key) {
    const p = THREAT_PRESETS[key]
    setThCat(p.category); setThIndicators(p.indicators)
  }

  const sevClass = { Low: 'badge-info', Medium: 'badge-warn', High: 'badge-danger', Critical: 'badge-danger' }
  const riskColor = { Low: '#68d391', Medium: '#f6ad55', High: '#fc8181', Critical: '#fc4444' }

  return (
    <div className="app-shell">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="logo">
          <div className="logo-icon"><ShieldIcon /></div>
          <div>
            <div className="logo-text">CyberGuard</div>
            <div className="logo-sub">AI Platform</div>
          </div>
        </div>

        <div className="nav-section">Modules</div>
        <button className={`nav-item ${activeTab === 'access' ? 'active' : ''}`} onClick={() => setActiveTab('access')}>
          <LockIcon /> Access Controls
        </button>
        <button className={`nav-item ${activeTab === 'threat' ? 'active' : ''}`} onClick={() => setActiveTab('threat')}>
          <AlertIcon /> Threat Detection
        </button>

        <div className="sidebar-footer">
          <div className="status-badge"><div className="dot" /> AI model online</div>
          <div style={{ padding: '0.4rem 0.75rem', fontSize: '11px', color: 'var(--text-dim)' }}>
            {analysisCount} analyses run
          </div>
        </div>
      </aside>

      {/* Main */}
      <main className="main">
        {/* Token bar */}
        <div className={`token-bar${tokenSaved ? ' saved' : ''}`}>
          <label><InfoIcon /> HF Token</label>
          <input
            type="password"
            placeholder="hf_..."
            value={token}
            onChange={e => setToken(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && saveToken()}
          />
          <button className="btn-save" onClick={saveToken}>
            {tokenSaved ? '✓ Saved' : 'Save'}
          </button>
        </div>

        <div className="model-info">
          <InfoIcon />
          Endpoint: <code>{HF_ENDPOINT}</code> · Model: <code>{MODEL}</code>
        </div>

        {/* Stats */}
        <div className="stats-row">
          <div className="stat-card">
            <div className="stat-num" style={{ color: 'var(--accent)' }}>{analysisCount}</div>
            <div className="stat-lbl">Analyses run</div>
          </div>
          <div className="stat-card">
            <div className="stat-num" style={{ color: 'var(--danger)' }}>{threatsBlocked}</div>
            <div className="stat-lbl">Threats flagged</div>
          </div>
          <div className="stat-card">
            <div className="stat-num" style={{ color: 'var(--success)' }}>{alerts.length}</div>
            <div className="stat-lbl">Active alerts</div>
          </div>
        </div>

        {/* Access Controls */}
        {activeTab === 'access' && (
          <>
            <div className="page-header">
              <div className="page-title">Access Control Analyzer</div>
              <div className="page-sub">AI-powered access policy evaluation using zero-trust principles</div>
            </div>

            <div className="card">
              <div className="card-title">
                Policy analyzer <span className="badge badge-info">AI-powered</span>
              </div>
              <div className="form-grid">
                <div className="form-group">
                  <label>User role</label>
                  <select value={acRole} onChange={e => setAcRole(e.target.value)}>
                    {['Admin','Developer','Analyst','Contractor','Guest','Service Account','Auditor'].map(r => <option key={r}>{r}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label>Resource type</label>
                  <select value={acResource} onChange={e => setAcResource(e.target.value)}>
                    {['Production database','Source code repository','Customer PII data','Financial records','Admin dashboard','API keys / secrets','Audit logs','Backup systems'].map(r => <option key={r}>{r}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label>Requested permission</label>
                  <select value={acPerm} onChange={e => setAcPerm(e.target.value)}>
                    {['Read','Write','Delete','Export / download','Execute','Admin / manage'].map(r => <option key={r}>{r}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label>Access context</label>
                  <select value={acContext} onChange={e => setAcContext(e.target.value)}>
                    {['Normal business hours','Outside business hours','Remote / VPN','New device','Foreign location','Shared network'].map(r => <option key={r}>{r}</option>)}
                  </select>
                </div>
                <div className="form-group full">
                  <label>Additional notes</label>
                  <textarea
                    placeholder="Describe unusual circumstances, request volume, urgency claims..."
                    value={acNotes}
                    onChange={e => setAcNotes(e.target.value)}
                  />
                </div>
              </div>
              <div className="btn-row">
                <button className="btn btn-primary" onClick={analyzeAccess} disabled={acLoading}>
                  {acLoading ? <><div className="spinner" style={{width:12,height:12}} /> Analyzing…</> : <><SendIcon /> Analyze with AI</>}
                </button>
                <button className="btn btn-ghost" onClick={() => { setAcResponse(''); setAcNotes('') }}>
                  <TrashIcon /> Clear
                </button>
              </div>
              <div className={`response-area${!acResponse && !acLoading ? ' empty' : ''}`}>
                {acLoading
                  ? <div className="thinking"><div className="spinner" /> AI is evaluating access policy…</div>
                  : acResponse || 'AI analysis will appear here…'
                }
              </div>
            </div>

            <div className="card">
              <div className="card-title">Quick-load scenarios</div>
              <div className="preset-grid">
                <button className="preset-btn" onClick={() => loadAccessPreset('admin-prod')}>
                  <strong>Admin → Prod DB</strong>Bulk delete at 2am, foreign IP
                </button>
                <button className="preset-btn" onClick={() => loadAccessPreset('contractor-pii')}>
                  <strong>Contractor → PII</strong>Export on last day of contract
                </button>
                <button className="preset-btn" onClick={() => loadAccessPreset('dev-secrets')}>
                  <strong>Developer → Secrets</strong>API key access, foreign location
                </button>
                <button className="preset-btn" onClick={() => loadAccessPreset('guest-admin')}>
                  <strong>Guest → Admin dash</strong>No approval, via VPN
                </button>
              </div>
            </div>
          </>
        )}

        {/* Threat Detection */}
        {activeTab === 'threat' && (
          <>
            <div className="page-header">
              <div className="page-title">Threat Detection & Prevention</div>
              <div className="page-sub">SOC-grade AI threat analysis with MITRE ATT&CK mapping · AI-determined severity</div>
            </div>

            <div className="card">
              <div className="card-title">
                Threat analyzer <span className="badge badge-danger">Live AI</span>
              </div>
              <div className="form-grid">
                <div className="form-group">
                  <label>Threat category</label>
                  <select value={thCat} onChange={e => setThCat(e.target.value)}>
                    {[
                      'Phishing / social engineering','SQL injection',
                      'Brute force / credential stuffing','Ransomware behavior',
                      'Insider threat','DDoS pattern','Zero-day exploit',
                      'Supply chain attack','XSS / CSRF','Lateral movement'
                    ].map(c => <option key={c}>{c}</option>)}
                  </select>
                </div>
                <div className="form-group full">
                  <label>Indicators / log snippet / IOCs</label>
                  <textarea
                    rows={5}
                    placeholder="Paste log lines, IP addresses, file hashes, network patterns, or describe observed behavior…"
                    value={thIndicators}
                    onChange={e => setThIndicators(e.target.value)}
                  />
                </div>
              </div>
              <div className="btn-row">
                <button className="btn btn-primary" onClick={analyzeThreat} disabled={thLoading}>
                  {thLoading ? <><div className="spinner" style={{width:12,height:12}} /> Analyzing…</> : <><AlertIcon /> Analyze threat</>}
                </button>
                <button className="btn btn-ghost" onClick={() => { setThResponse(''); setThIndicators(''); setRiskScore(null); setXaiExplanation(null) }}>
                  <TrashIcon /> Clear
                </button>
              </div>

              {riskScore && (
                <div className="risk-meter">
                  <span className="risk-label">Risk score</span>
                  <div className="risk-track">
                    <div className="risk-fill" style={{ width: `${riskScore.score}%`, background: riskColor[riskScore.sev] }} />
                  </div>
                  <span className="risk-val">{riskScore.score}%</span>
                </div>
              )}

              {xaiExplanation && (
                <div style={{
                  margin: '12px 0 0',
                  padding: '1rem',
                  background: 'var(--bg-input)',
                  border: '1px solid rgba(99,179,237,0.25)',
                  borderLeft: '3px solid var(--accent)',
                  borderRadius: 'var(--radius)',
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '7px', marginBottom: '6px' }}>
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg>
                    <span style={{ fontSize: '11px', fontWeight: '600', color: 'var(--accent)', letterSpacing: '0.08em', textTransform: 'uppercase' }}>Why this score? — XAI Explanation</span>
                  </div>
                  <p style={{ fontSize: '13px', color: 'var(--text)', lineHeight: '1.75', margin: 0 }}>{xaiExplanation}</p>
                </div>
              )}

              <div className={`response-area${!thResponse && !thLoading ? ' empty' : ''}`}>
                {thLoading
                  ? <div className="thinking"><div className="spinner" /> AI is running threat analysis…</div>
                  : thResponse || 'Threat intelligence will appear here…'
                }
              </div>
            </div>

            <div className="card">
              <div className="card-title">Threat scenario presets</div>
              <div className="preset-grid">
                <button className="preset-btn" onClick={() => loadThreatPreset('phish')}>
                  <strong>Spear phishing</strong>Targeted CEO email, malicious link
                </button>
                <button className="preset-btn" onClick={() => loadThreatPreset('sqli')}>
                  <strong>SQL injection</strong>Login form attack, 847 reqs/4min
                </button>
                <button className="preset-btn" onClick={() => loadThreatPreset('ransomware')}>
                  <strong>Ransomware</strong>Mass encryption + C2 beaconing
                </button>
                <button className="preset-btn" onClick={() => loadThreatPreset('insider')}>
                  <strong>Insider threat</strong>Bulk exfil post-resignation
                </button>
              </div>
            </div>

            <div className="card">
              <div className="card-title">
                Alert feed <span className="badge badge-warn">Live</span>
              </div>
              <ul className="log-list">
                {alerts.map((a, i) => (
                  <li className="log-item" key={i}>
                    <span className="log-time">{a.time}</span>
                    <span className="log-msg">{a.msg}</span>
                    <span className={`badge ${sevClass[a.sev] || 'badge-info'}`}>{a.sev}</span>
                  </li>
                ))}
              </ul>
            </div>
          </>
        )}
      </main>
    </div>
  )
}
