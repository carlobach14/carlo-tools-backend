// ┌───────────────────────────────────────────────────────────┐
// │                 CARLO TOOLS BACKEND PROXY                 │
// │  Purpose: Proxy API requests for site tools securely      │
// │  Node.js + Express                                         │
// │  Author: Carlo14                                           │
// └───────────────────────────────────────────────────────────┘

const express = require('express');
const fetch = require('node-fetch');
const cors = require('cors');
const app = express();
const PORT = process.env.PORT || 3000;

// ---- API KEYS ----
const SCREENSHOT_API_KEY = 'a1438b';
const SAFE_BROWSING_API_KEY = 'AIzaSyAgXNCOX3OYW6XBUiRvs7MTG6LmSe_mMiw';
const URLSCAN_API_KEY = '01979773-6197-75d6-a282-afd0506b78ec';
const VIRUSTOTAL_API_KEY = '151239d6cbacb266c01bea07a17c013d11fa15964e952c6f898af5db5b58a842';

// ---- MIDDLEWARE ----
app.use(cors());
app.use(express.json());

// ---- PROXY ROUTE ----
app.get('/proxy', async (req, res) => {
  const url = req.query.url;
  if (!url) return res.status(400).json({ error: 'Missing URL parameter' });

  try {
    // ---- VirusTotal Scan ----
    const vtResp = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: {
        'x-apikey': VIRUSTOTAL_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: `url=${encodeURIComponent(url)}`
    });
    const vtJson = await vtResp.json();
    const vtId = vtJson.data?.id || null;

    // ---- URLScan Scan ----
    const usResp = await fetch('https://urlscan.io/api/v1/scan/', {
      method: 'POST',
      headers: {
        'API-Key': URLSCAN_API_KEY,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ url: url, public: 'on' })
    });
    const usJson = await usResp.json();
    const urlscanUUID = usJson.uuid || null;

    // ---- ScreenshotMachine Preview ----
    const screenshotURL = `https://api.screenshotmachine.com/?key=${SCREENSHOT_API_KEY}&url=${encodeURIComponent(url)}&dimension=1024x768`;

    res.json({
      virustotal: vtId,
      urlscan: urlscanUUID,
      screenshot: screenshotURL
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error scanning URL', details: err.toString() });
  }
});

// ---- SAFE BROWSING CHECK ----
app.get('/safecheck', async (req, res) => {
  const url = req.query.url;
  if (!url) return res.status(400).json({ error: 'Missing URL parameter' });

  try {
    const apiUrl = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${SAFE_BROWSING_API_KEY}`;
    const body = {
      client: {
        clientId: "CarloTools",
        clientVersion: "1.0"
      },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }]
      }
    };

    const resp = await fetch(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const json = await resp.json();
    res.json(json);
  } catch (err) {
    res.status(500).json({ error: 'Error checking URL safety', details: err.toString() });
  }
});

// ---- START SERVER ----
app.listen(PORT, () => {
  console.log(`Carlo Tools Proxy running on port ${PORT}`);
});
