/**
 * Drives a Carmentis Desk "auth by public key" exchange from the browser.
 * Requires the @cmts-dev/carmentis-desk-connect-js UMD bundle (global `CarmentisConnect`).
 * Flow: ask the server for a challenge, have Desk sign it (canonical JSON), post the result back.
 */
async function postJSON(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(Array.isArray(data.message) ? data.message.join(', ') : data.message || 'Request failed');
  return data;
}

async function authenticateWithDesk(challengeUrl, verifyUrl, relayUrl) {
  if (!window.CarmentisConnect) throw new Error('Carmentis Desk connector script did not load.');
  const { challenge } = await postJSON(challengeUrl);

  const { publicKey, signature, payload } = await new Promise((resolve, reject) => {
    const popup = window.CarmentisConnect.createCarmentisJsonRpcPopup({
      relayUrl,
      title: 'Authenticate with Carmentis Desk',
      request: {
        jsonrpc: '2.0',
        id: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
        method: '/v1/auth/pk',
        params: { origin: 'Carmentis KMS', challenge, sigMethod: 'canonical-json' },
      },
      onResponse(response) {
        // Settle first: close() synchronously triggers onClose, which would otherwise reject.
        resolve(response.result);
        popup.close();
      },
      onError(err) {
        reject(new Error(err.message || 'Carmentis Desk authentication failed'));
        popup.close();
      },
      onClose() {
        reject(new Error('Carmentis Desk window was closed before the authentication completed.'));
      },
    });
    popup.open().catch(reject);
  });

  return postJSON(verifyUrl, { challenge, publicKey, signature, payload });
}
