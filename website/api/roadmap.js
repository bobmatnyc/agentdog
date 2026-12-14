import {roadmap} from '../lib/roadmap.js';
export default async function handler(req, res) {
  try {
    const content = await roadmap();
    res.setHeader('Cache-Control','public, s-maxage=300, stale-while-revalidate=3600');
    res.setHeader('Content-Type','text/html; charset=utf-8');
    res.status(200).send(content);
  } catch {
    res.status(503).end();
  }
}
