export function logSecurityEvent(event, details = {}) {
  const payload = {
    ts: new Date().toISOString(),
    type: 'security_event',
    event,
    ...details
  };

  console.log(JSON.stringify(payload));
}
