"use strict";

function decodeBase64URL(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  return Uint8Array.from(atob(padded), character => character.charCodeAt(0));
}

function encodeBase64URL(value) {
  let binary = "";
  for (const byte of new Uint8Array(value)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function creationOptions(value) {
  const options = value.publicKey;
  options.challenge = decodeBase64URL(options.challenge);
  options.user.id = decodeBase64URL(options.user.id);
  options.excludeCredentials = (options.excludeCredentials || []).map(item => ({...item, id: decodeBase64URL(item.id)}));
  return {publicKey: options};
}

function requestOptions(value) {
  const options = value.publicKey;
  options.challenge = decodeBase64URL(options.challenge);
  options.allowCredentials = (options.allowCredentials || []).map(item => ({...item, id: decodeBase64URL(item.id)}));
  return {publicKey: options};
}

function serializeCredential(credential) {
  const response = credential.response;
  const value = {id: credential.id, rawId: encodeBase64URL(credential.rawId), type: credential.type, response: {clientDataJSON: encodeBase64URL(response.clientDataJSON)}};
  if (response.attestationObject) {
    value.response.attestationObject = encodeBase64URL(response.attestationObject);
    value.response.transports = response.getTransports ? response.getTransports() : [];
  } else {
    value.response.authenticatorData = encodeBase64URL(response.authenticatorData);
    value.response.signature = encodeBase64URL(response.signature);
    value.response.userHandle = response.userHandle ? encodeBase64URL(response.userHandle) : "";
  }
  return JSON.stringify(value);
}

async function postForm(path, fields) {
  const response = await fetch(path, {method: "POST", headers: {"Content-Type": "application/x-www-form-urlencoded"}, body: new URLSearchParams(fields), credentials: "same-origin"});
  if (!response.ok) {
    const error = new Error((await response.text()).trim() || "The passkey operation failed.");
    error.status = response.status;
    error.retryAfter = parseInt(response.headers.get("Retry-After") || "", 10) || 0;
    throw error;
  }
  return response.json();
}

function showPasskeyError(error) {
  const target = document.getElementById("passkey-error");
  if (!target) return;
  target.textContent = error && error.message ? error.message : "The passkey operation failed.";
  target.hidden = false;
}

document.addEventListener("DOMContentLoaded", () => {
  const register = document.getElementById("passkey-register");
  if (register) register.addEventListener("click", async () => {
    try {
      if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
      const csrf = register.dataset.csrf;
      const verification = document.getElementById("passkey-verification").value;
      if (!verification) throw new Error("Enter your current password or verification code.");
      const options = await postForm("/account/security/passkeys/begin", {csrf, verification});
      const credential = await navigator.credentials.create(creationOptions(options));
      if (!credential) throw new Error("Passkey registration was cancelled.");
      const result = await postForm("/account/security/passkeys/finish", {csrf, name: document.getElementById("passkey-name").value, credential: serializeCredential(credential)});
      window.location.assign(result.redirect);
    } catch (error) { showPasskeyError(error); }
  });

  const stepUp = document.getElementById("step-up-passkey");
  if (stepUp) {
    const confirmWithPasskey = async () => {
      if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
      const csrf = stepUp.dataset.csrf;
      const next = stepUp.dataset.next;
      const options = await postForm("/step-up/passkey/begin", {csrf, next});
      const credential = await navigator.credentials.get(requestOptions(options));
      if (!credential) throw new Error("Passkey verification was cancelled.");
      const result = await postForm("/step-up/passkey/finish", {csrf, credential: serializeCredential(credential)});
      window.location.assign(result.redirect);
    };
    stepUp.addEventListener("click", async () => {
      try { await confirmWithPasskey(); } catch (error) { showPasskeyError(error); }
    });
    // When a passkey is the way to confirm, ask for it at once. Dismissing the prompt, or a browser that wants a
    // click first, quietly leaves the button as the way to try again.
    if (stepUp.hasAttribute("data-auto") && window.PublicKeyCredential) {
      confirmWithPasskey().catch(error => {
        if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) return;
        if (error && /cancelled/i.test(error.message || "")) return;
        showPasskeyError(error);
      });
    }
  }

  const login = document.getElementById("passkey-login");
  const loginForm = document.getElementById("login-form");
  if (login && loginForm) {
    // Signs in with a passkey. Without a username the authenticator offers the passkeys it holds for this site
    // and the passkey says who is signing in. In conditional mode the browser lists them in the username field's autofill.
    const signIn = async (conditional, signal) => {
      const csrf = loginForm.elements.csrf.value;
      const next = loginForm.elements.next.value;
      const username = conditional ? "" : loginForm.elements.username.value.trim();
      const options = await postForm("/login/passkey/begin", {csrf, username, next});
      const request = requestOptions(options);
      if (conditional) request.mediation = "conditional";
      if (signal) request.signal = signal;
      const credential = await navigator.credentials.get(request);
      if (!credential) throw new Error("Passkey sign-in was cancelled.");
      const result = await postForm("/login/passkey/finish", {csrf, credential: serializeCredential(credential)});
      window.location.assign(result.redirect);
    };

    let autofill = null;
    let failures = 0;
    const startAutofill = () => {
      autofill = new AbortController();
      const run = async () => {
        try { await signIn(true, autofill.signal); }
        catch (error) {
          if (error && error.name === "AbortError") return;
          if (error && error.name === "NotAllowedError") return; // dismissed or nothing to offer
          showPasskeyError(error);
          // The challenge lasts five minutes: after a failed attempt offer the passkeys again with a fresh one, but
          // never in a tight loop. Back off (and honour Retry-After), and give up after a few failures: the button
          // still works. Retrying a refused request (429) at once only keeps it refused.
          failures++;
          if (failures >= 3 || (error && error.status === 403)) return;
          const wait = Math.max(error && error.retryAfter ? error.retryAfter * 1000 : 0, 2000 * 2 ** failures);
          setTimeout(startAutofill, wait);
        }
      };
      run();
    };
    if (window.PublicKeyCredential && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then(available => { if (available) startAutofill(); }).catch(() => {});
    }

    login.addEventListener("click", async () => {
      const resume = autofill !== null;
      try {
        if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
        if (autofill) autofill.abort(); // only one WebAuthn request may be pending
        await signIn(false);
      } catch (error) {
        if (!error || error.name !== "AbortError") showPasskeyError(error);
        if (resume) startAutofill();
      }
    });
  }
});
