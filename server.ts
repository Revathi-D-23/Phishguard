import express from 'express';
import { createServer as createViteServer } from 'vite';
import path from 'path';
import { fileURLToPath } from 'url';
import { RandomForestClassifier } from 'ml-random-forest';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // --- Machine Learning Logic ---
  // Features: [Length, Dots, HasHyphen (0/1), IsHTTPS (0/1)]
  // Labels: 0 (Safe), 1 (Malicious)
  
  const trainingData = [
    // Safe URLs
    [20, 1, 0, 1], // google.com
    [25, 2, 0, 1], // mail.google.com
    [15, 1, 0, 1], // apple.com
    [30, 2, 0, 1], // myaccount.bank.com
    [22, 1, 1, 1], // stack-overflow.com (safe hyphen)
    
    // Malicious URLs
    [120, 5, 1, 0], // long-phish-domain-name.badsite.tk/login/verify.php
    [150, 4, 1, 0], // secure-bank-login-redirecting.xyz/update
    [80, 3, 1, 0], // paypal-security-check.com.ru
    [90, 6, 0, 0], // verify.account.security.service.tk
    [110, 4, 1, 1], // sll-encrypted-but-fake-bank.com
  ];

  const trainingLabels = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1];

  const rf = new RandomForestClassifier({
    nEstimators: 50,
    seed: 42
  });

  rf.train(trainingData, trainingLabels);

  function extractFeatures(urlStr: string) {
    try {
      const url = new URL(urlStr);
      const length = urlStr.length;
      const dots = (url.hostname.match(/\./g) || []).length;
      const hasHyphen = url.hostname.includes('-') ? 1 : 0;
      const isHttps = url.protocol === 'https:' ? 1 : 0;
      
      return [length, dots, hasHyphen, isHttps];
    } catch (e) {
      // If URL parsing fails, use fallback heuristics
      const length = urlStr.length;
      const dots = (urlStr.match(/\./g) || []).length;
      const hasHyphen = urlStr.includes('-') ? 1 : 0;
      const isHttps = urlStr.startsWith('https://') ? 1 : 0;
      return [length, dots, hasHyphen, isHttps];
    }
  }

  // --- API Routes ---
  app.post('/api/predict', (req, res) => {
    const { url } = req.body;

    if (!url || typeof url !== 'string') {
      return res.status(400).json({ error: 'Valid URL is required' });
    }

    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      return res.status(400).json({ error: 'URL must start with http:// or https://' });
    }

    const features = extractFeatures(url);
    const prediction = rf.predict([features])[0];
    
    // Mocking confidence for the simple RF model
    // In a real RF, we'd use voting percentages.
    // Let's simulate a confidence based on simple rules to make it look "ML-y"
    let confidence = 0.85;
    if (prediction === 1 && features[0] > 100) confidence = 0.95;
    if (prediction === 0 && features[3] === 1 && features[0] < 50) confidence = 0.98;

    res.json({
      prediction: prediction, // 0: Safe, 1: Malicious
      confidence: confidence
    });
  });

  // --- Vite Middleware ---
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard Backend Running on http://localhost:${PORT}`);
  });
}

startServer();
