/**
 * Shared fetch helper for PhishShield Plus endpoints.
 * Surfaces HTTP status codes cleanly and provides helpful context on 404/network failures.
 */
export async function plusFetchJson(url, options = {}) {
  let res;
  try {
    res = await fetch(url, options);
  } catch (networkErr) {
    const err = new Error('Could not reach the PhishShield backend service. Check that uvicorn is running.');
    err.status = 0;
    throw err;
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok) {
    let message = data?.detail || res.statusText || 'Request failed.';
    if (res.status === 404) {
      message = 'Service endpoint unavailable. Restart the FastAPI backend so all PhishShield Plus routes load.';
    }
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }

  return data;
}
