// A healthcheck observes service availability: the API answers /health/ready only while
// PostgreSQL does. Managed readiness (Magnus) has a separate
// authenticated endpoint and never follows merely from a running process.
if (process.argv[2] === 'worker') {
  const { database } = await import('@hivemagnus/embermend-store');
  const db = database(process.env.DATABASE_URL);
  try { process.kill(1, 0); await db.$queryRaw`SELECT 1`; } catch { process.exitCode = 1; } finally { await db.$disconnect(); }
} else {
  const port = process.env.EMBERMEND_PORT ?? '4180';
  if (process.env.EMBERMEND_TLS_CERT_FILE) {
    // The API serves TLS. This probe goes to the same container over loopback and sends no
    // credential, so it asks for the status without checking the certificate's name or issuer.
    const { request } = await import('node:https');
    const status = await new Promise(resolve => { const probe = request({ host: '127.0.0.1', port, path: '/health/ready', method: 'GET', rejectUnauthorized: false, timeout: 3000 }, response => { response.resume(); resolve(response.statusCode ?? 0); }); probe.on('timeout', () => probe.destroy()); probe.on('error', () => resolve(0)); probe.end(); });
    if (status < 200 || status > 299) process.exitCode = 1;
  } else {
    try { const response = await fetch('http://127.0.0.1:' + port + '/health/ready', { signal: AbortSignal.timeout(3000), redirect: 'error' }); if (!response.ok) process.exitCode = 1; }
    catch { process.exitCode = 1; }
  }
}
