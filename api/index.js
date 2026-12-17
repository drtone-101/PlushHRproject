'use strict';
const { neon } = require('@neondatabase/serverless');
const { createApp } = require('../server/core');

let app;
function getApp() {
  if (!app) {
    const sql = neon(process.env.DATABASE_URL);
    app = createApp({ query: (text, params) => sql.query(text, params), secret: process.env.SESSION_SECRET });
  }
  return app;
}

module.exports = async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = String(req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const out = await getApp().handle({ method: req.method, path: url.pathname.replace(/\/$/, ''), query: Object.fromEntries(url.searchParams), body: req.body, headers: req.headers, ip });
  res.statusCode = out.status;
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
  if (out.raw) return res.end(out.raw);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(out.json));
};
