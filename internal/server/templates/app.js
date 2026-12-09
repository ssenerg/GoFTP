"use strict";
// Enhancements for goftp's pages, which work without them. The server's CSP
// admits this script by its hash.
(() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  const human = n => {
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return i ? `${n.toFixed(1)} ${units[i]}` : `${n} B`;
  };

  const icon = id => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "i");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#i-" + id);
    svg.append(use);
    return svg;
  };

  // detailOf reads why the server refused a request: the second line of
  // its plain-text answer, if it has one.
  const detailOf = async resp => {
    if (!resp) return "";
    try {
      return ((await resp.text()).split("\n")[1] || "").trim();
    } catch {
      return "";
    }
  };

  // Confirmations are shown once, not again on reload.
  const params = new URLSearchParams(location.search);
  const shown = ["uploaded", "created", "renamed", "restored", "deleted", "undo", "trashed", "moved", "copied", "to", "done", "granted", "ungranted", "recovered"]
    .filter(p => params.has(p));
  if (shown.length) {
    for (const p of shown) params.delete(p);
    history.replaceState(null, "", location.pathname + (params.size ? "?" + params : ""));
  }

  // Passkeys (WebAuthn): the server sends and takes binary values in
  // base64url, which browsers that lack the JSON forms get converted.
  const fromB64 = s => {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
  };
  const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const ids = list => (list || []).map(c => ({ ...c, id: fromB64(c.id) }));
  const creationOptions = o => PublicKeyCredential.parseCreationOptionsFromJSON
    ? PublicKeyCredential.parseCreationOptionsFromJSON(o)
    : { ...o, challenge: fromB64(o.challenge), user: { ...o.user, id: fromB64(o.user.id) }, excludeCredentials: ids(o.excludeCredentials) };
  const requestOptions = o => PublicKeyCredential.parseRequestOptionsFromJSON
    ? PublicKeyCredential.parseRequestOptionsFromJSON(o)
    : { ...o, challenge: fromB64(o.challenge), allowCredentials: ids(o.allowCredentials) };
  const credentialJSON = cred => {
    try {
      if (cred.toJSON) return cred.toJSON();
    } catch {}
    const r = cred.response;
    const out = { id: cred.id, rawId: toB64(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment,
      clientExtensionResults: cred.getClientExtensionResults(), response: { clientDataJSON: toB64(r.clientDataJSON) } };
    if (r.attestationObject) {
      out.response.attestationObject = toB64(r.attestationObject);
      out.response.transports = r.getTransports ? r.getTransports() : [];
    }
    if (r.authenticatorData) {
      out.response.authenticatorData = toB64(r.authenticatorData);
      out.response.signature = toB64(r.signature);
      out.response.userHandle = r.userHandle ? toB64(r.userHandle) : null;
    }
    return out;
  };
  const postJSON = async (url, body) => {
    let resp = null;
    try {
      resp = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    } catch {
      throw new Error("The connection was lost. Try again.");
    }
    if (!resp.ok) throw new Error((await detailOf(resp)) || `It did not work (error ${resp.status}).`);
    return resp.json();
  };
  const passkeyFailed = (e, cancelled) => e.name === "NotAllowedError" ? cancelled
    : e.name === "InvalidStateError" ? "This device has a passkey for you here already."
    : e.message || "The passkey did not work. Try again.";

  // Signing in with a passkey: with the button, or by picking one where the
  // browser offers them, under the username.
  const passkeyBox = $(".passkey-signin");
  if (passkeyBox && window.PublicKeyCredential) {
    passkeyBox.hidden = false;
    const error = $(".popover-error", passkeyBox);
    const button = $("#passkey-signin");
    const next = ($("input[name=next]") || {}).value || "/";
    let waiting = null;
    const signIn = async mediation => {
      const { options, token } = await postJSON("/.auth/passkey", { action: "begin" });
      const abort = new AbortController();
      if (mediation === "conditional") waiting = abort;
      else if (waiting) waiting.abort();
      const cred = await navigator.credentials.get({ publicKey: requestOptions(options.publicKey), mediation, signal: abort.signal });
      const done = await postJSON("/.auth/passkey", { action: "finish", token, next, credential: credentialJSON(cred) });
      location.assign(done.next);
    };
    button.addEventListener("click", async () => {
      error.hidden = true;
      button.disabled = true;
      try {
        await signIn("optional");
      } catch (e) {
        error.textContent = passkeyFailed(e, "No passkey was picked, or this device has none for this site.");
        error.hidden = false;
      }
      button.disabled = false;
    });
    if (PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then(ok => ok && signIn("conditional")).catch(e => {
        if (e.name !== "AbortError" && e.name !== "NotAllowedError") {
          error.textContent = passkeyFailed(e, "");
          error.hidden = false;
        }
      });
    }
  }

  // Adding a passkey, after the password.
  const addPasskey = $("#add-passkey");
  if (addPasskey) {
    const error = addPasskey.parentElement.querySelector(".popover-error");
    if (!window.PublicKeyCredential) {
      addPasskey.hidden = true;
      $(".passkey-unsupported").hidden = false;
    }
    const submit = $("button[type=submit]", addPasskey);
    addPasskey.addEventListener("submit", async e => {
      e.preventDefault();
      error.hidden = true;
      submit.disabled = true;
      try {
        const { options, token } = await postJSON("/.auth/passkeys", { action: "begin", password: addPasskey.elements.password.value, code: addPasskey.elements.code?.value });
        const cred = await navigator.credentials.create({ publicKey: creationOptions(options.publicKey) });
        await postJSON("/.auth/passkeys", { action: "finish", token, name: addPasskey.elements.name.value, credential: credentialJSON(cred) });
        location.assign("/.auth/passkeys?done=added");
        return;
      } catch (e) {
        error.textContent = passkeyFailed(e, "The passkey was not made: it was cancelled, or took too long.");
        error.hidden = false;
      }
      submit.disabled = false;
    });
  }

  // Upload notifications on this device (Web Push), from the Shared page.
  // A subscription lasts as long as the session it was sent in, so it is
  // sent again on each visit.
  const push = $("#push");
  if (push && "serviceWorker" in navigator && "PushManager" in window && window.Notification) {
    const button = $("button", push), error = $(".push-error", push);
    const send = async (action, sub) => {
      const resp = await fetch("/.push/", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, ...sub.toJSON() }) });
      if (!resp.ok) throw new Error((await detailOf(resp)) || `It did not work (error ${resp.status}).`);
    };
    navigator.serviceWorker.register("/.push/worker.js", { scope: "/.push/" }).then(async reg => {
      let sub = await reg.pushManager.getSubscription();
      const show = () => {
        button.textContent = sub ? "Turn off" : "Turn on";
        button.setAttribute("aria-pressed", String(!!sub));
        push.hidden = false;
      };
      if (sub) send("subscribe", sub).catch(() => {});
      show();
      button.addEventListener("click", async () => {
        button.disabled = true;
        error.hidden = true;
        try {
          if (sub) {
            await send("unsubscribe", sub);
            await sub.unsubscribe();
            sub = null;
          } else if (await Notification.requestPermission() === "granted") {
            const made = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64(push.dataset.key) });
            try {
              await send("subscribe", made);
            } catch (e) {
              await made.unsubscribe();
              throw e;
            }
            sub = made;
          } else {
            throw new Error("Notifications are blocked for this site: allow them in the browser's settings.");
          }
        } catch (e) {
          error.textContent = e.message || "It did not work. Try again.";
          error.hidden = false;
        }
        button.disabled = false;
        show();
      });
    }).catch(() => {});
  }

  // The editor: Ctrl or Cmd+S saves, and leaving with changes unsaved asks
  // first.
  const editor = $("form.editor");
  if (editor) {
    const text = editor.elements.text;
    const start = text.value;
    let saving = false;
    editor.addEventListener("submit", () => { saving = true; });
    addEventListener("beforeunload", e => {
      if (!saving && text.value !== start) e.preventDefault();
    });
    editor.addEventListener("keydown", e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        editor.requestSubmit();
      }
    });
  }

  // Times in the visitor's time zone.
  const when = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  for (const t of $$("time[datetime]")) {
    const d = new Date(t.dateTime);
    if (!Number.isNaN(d.getTime())) {
      t.title = t.textContent;
      t.textContent = when.format(d);
    }
  }

  // Thumbnails that cannot be made leave the file's icon.
  for (const img of $$("img.thumb")) {
    if (img.complete && !img.naturalWidth) img.remove();
    else img.addEventListener("error", () => img.remove());
  }

  // The viewer: arrows go to the previous and next file, Escape back to the
  // folder; on touch screens, so do swipes across a picture.
  const stage = $("#stage");
  if (stage) {
    document.addEventListener("keydown", e => {
      if (e.ctrlKey || e.metaKey || e.altKey || (e.target.closest && e.target.closest("input, textarea, select, video, audio"))) return;
      const to = { ArrowLeft: $("#prev"), ArrowRight: $("#next") }[e.key];
      if (to) location.assign(to.href);
      else if (e.key === "Escape") location.assign(stage.dataset.folder);
    });
    if (stage.dataset.kind === "image") {
      let start = null;
      stage.addEventListener("pointerdown", e => {
        if (e.pointerType !== "mouse") start = { x: e.clientX, y: e.clientY };
      });
      stage.addEventListener("pointerup", e => {
        if (!start) return;
        const dx = e.clientX - start.x;
        const dy = e.clientY - start.y;
        start = null;
        if (Math.abs(dx) < 60 || Math.abs(dy) > Math.abs(dx) / 2) return;
        const to = dx < 0 ? $("#next") : $("#prev");
        if (to) location.assign(to.href);
      });
      stage.addEventListener("pointercancel", () => { start = null; });
    }
  }

  // The list or grid of a folder: a choice made here is remembered for the
  // folder, on this device.
  const entries = $("#entries");
  if (entries) {
    const key = "goftp-layout:" + location.pathname;
    const apply = layout => {
      entries.classList.toggle("grid", layout === "grid");
      entries.dataset.layout = layout;
      for (const b of $$(".layout-toggle [data-layout]")) {
        if (b.dataset.layout === layout) b.setAttribute("aria-current", "true");
        else b.removeAttribute("aria-current");
      }
    };
    let saved = null;
    try {
      saved = localStorage.getItem(key);
    } catch {}
    if ("auto" in entries.dataset && (saved === "grid" || saved === "list")) apply(saved);
    for (const b of $$(".layout-toggle [data-layout]")) {
      b.addEventListener("click", e => {
        e.preventDefault();
        apply(b.dataset.layout);
        try {
          localStorage.setItem(key, b.dataset.layout);
        } catch {}
      });
    }
  }

  // Filtering the listing; "/" jumps to the filter, Escape clears it.
  // Enter searches the folders in it too, where the filter is a search
  // form.
  const filter = $("#filter");
  if (filter) {
    $("#search").hidden = false;
    const rows = $$("tr[data-name]");
    const none = $("#no-match");
    const apply = () => {
      const q = filter.value.trim().toLowerCase();
      let shown = 0;
      for (const row of rows) {
        row.hidden = q !== "" && !row.dataset.name.includes(q);
        if (!row.hidden) shown++;
      }
      none.hidden = shown > 0;
    };
    filter.addEventListener("input", apply);
    document.addEventListener("keydown", e => {
      const typing = e.target.closest && e.target.closest("input, textarea, select");
      if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        filter.focus();
      } else if (e.key === "Escape" && e.target === filter) {
        filter.value = "";
        apply();
        filter.blur();
      }
    });
  }

  // The toolbar's popovers open below their button, aligned to its right
  // edge, or to its left edge when they would leave the window that way.
  const place = pop => {
    pop.classList.remove("start");
    if (pop.getBoundingClientRect().left < 0) pop.classList.add("start");
  };

  // New folder: a popover whose errors show in place.
  const box = $(".newfolder");
  if (box) {
    const form = $("form", box);
    const name = $("input[name=folder]", form);
    const error = $(".popover-error", form);
    box.addEventListener("toggle", () => {
      if (!box.open) return;
      place(form);
      name.focus();
    });
    box.addEventListener("keydown", e => {
      if (e.key === "Escape" && box.open) {
        box.open = false;
        $("summary", box).focus();
      }
    });
    document.addEventListener("click", e => {
      if (box.open && !box.contains(e.target)) box.open = false;
    });
    const submit = $("button[type=submit]", form);
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const folder = name.value.trim();
      let status = 400;
      if (folder !== "") {
        submit.disabled = true;
        try {
          status = (await fetch(form.action, { method: "POST", body: new URLSearchParams({ folder }) })).status;
        } catch {
          status = 0;
        }
        submit.disabled = false;
      }
      if (status === 201) {
        location.assign(form.action + "?created=" + encodeURIComponent(folder));
        return;
      }
      error.textContent = {
        0: "The connection was lost. Try again.",
        400: "Folder names cannot be empty or very long, start with a dot, or contain /, \\ or control characters.",
        401: "You were signed out. Sign in and try again.",
        403: "You may not create folders here.",
        409: "Something with this name already exists here.",
      }[status] || `The folder could not be created (error ${status}).`;
      error.hidden = false;
      name.select();
    });
  }

  // Share links: the form asks for a link, which is shown once, with a
  // button to copy it.
  const shareFailed = {
    0: "The connection was lost. Try again.",
    400: "Give the link a password of at least 8 characters, or none.",
    401: "You were signed out. Sign in and try again.",
    403: "You may not share this.",
    404: "It is no longer here. Reload the page.",
    409: "You have too many links. Revoke some under Shared links first.",
    503: "The server is busy. Try again in a moment.",
  };
  // ipKey writes the IP address or CIDR range s one way, so that the same
  // one written twice is found: "" for none, null if s is neither. The
  // server checks them again, and also finds ranges that differ only in
  // the bits past their length.
  const ipKey = s => {
    s = s.trim();
    if (!s) return "";
    const [addr, bits, extra] = s.split("/");
    let host = addr;
    let max = 32;
    if (extra !== undefined) return null;
    if (!/^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(addr)) {
      if (!/^[0-9a-f:.]+$/i.test(addr) || !addr.includes(":")) return null;
      try {
        host = new URL(`http://[${addr}]/`).hostname;
      } catch {
        return null;
      }
      max = 128;
    }
    if (bits === undefined) return `${host}/${max}`;
    if (!/^(0|[1-9]\d{0,2})$/.test(bits) || +bits > max) return null;
    return `${host}/${bits}`;
  };

  const shareForm = (form, name) => {
    const error = $(".popover-error", form);
    const submit = $("button[type=submit]", form);
    // The addresses the link works from: one field each, checked as typed.
    const ips = $(".share-ips", form);
    const add = $(".share-ip-add", form);
    const checkIPs = () => {
      const seen = new Set();
      for (const input of $$("input[name=ip]", form)) {
        const key = ipKey(input.value);
        let problem = "";
        if (key === null) problem = "Write an IP address, such as 203.0.113.7, or a range, such as 10.0.0.0/8.";
        else if (key && seen.has(key)) problem = "This one is listed already.";
        if (key) seen.add(key);
        input.setCustomValidity(problem);
      }
    };
    ips.addEventListener("input", checkIPs);
    add.hidden = false;
    add.addEventListener("click", () => {
      const row = document.createElement("div");
      row.className = "share-ip";
      const input = $("input[name=ip]", form).cloneNode();
      input.value = "";
      input.placeholder = "Another IP or range";
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "icon-btn";
      remove.title = "Remove";
      remove.setAttribute("aria-label", "Remove this IP address or range");
      remove.append(icon("x"));
      remove.addEventListener("click", e => {
        // Once the row is gone, the popover would take this click for
        // one outside it, and close.
        e.stopPropagation();
        row.remove();
        add.hidden = false;
        add.focus();
        checkIPs();
      });
      row.append(input, remove);
      ips.append(row);
      // As many as the server takes.
      add.hidden = $$(".share-ip", form).length >= 32;
      input.focus();
    });
    // What a use is depends on what the link lets people do.
    const noun = $(".share-noun", form);
    const size = $(".share-size", form);
    const kind = form.elements.kind;
    kind.addEventListener("change", () => {
      noun.textContent = kind.value === "upload" ? "Files" : "Downloads";
      // Only what is sent through a link has a size to limit.
      size.hidden = kind.value !== "upload";
      if (size.hidden) form.elements.max_size.value = "";
    });
    form.addEventListener("submit", async e => {
      e.preventDefault();
      submit.disabled = true;
      let status = 0;
      let link = null;
      let detail = "";
      try {
        // Not form.action: the form's field named "action" hides it.
        const resp = await fetch(form.getAttribute("action"), {
          method: "POST",
          body: new URLSearchParams(new FormData(form)),
          headers: { Accept: "application/json" },
        });
        status = resp.status;
        if (status === 201) link = await resp.json();
        else detail = await detailOf(resp);
      } catch {
        link = null;
      }
      submit.disabled = false;
      if (!link) {
        error.textContent = detail || shareFailed[status] || `The link could not be created (error ${status}).`;
        error.hidden = false;
        return;
      }
      const password = form.elements.password.value !== "";
      let limit = link.max_uses ? `, for ${link.max_uses} ${link.upload ? "files" : "downloads"} at most` : "";
      if (link.max_size) limit += `, up to ${link.max_size} in all`;
      if (link.allowed_ips?.length) limit += `, only from ${link.allowed_ips.join(", ")}`;
      const title = document.createElement("p");
      title.className = "form-title";
      title.append(icon("check"), "Link created");
      const url = document.createElement("input");
      url.className = "share-url";
      url.readOnly = true;
      url.value = link.url;
      url.setAttribute("aria-label", "The link");
      url.addEventListener("focus", () => url.select());
      const note = document.createElement("p");
      note.className = "share-note";
      note.textContent = `Anyone with it${password ? " and the password" : ""} can ${link.upload ? "upload files to" : "open"} “${name}” ` +
        `until ${when.format(new Date(link.expires_at))}${limit}. Copy it now: it is shown only this once.`;
      const result = document.createElement("div");
      result.className = "share-result";
      result.append(title, url);
      if (navigator.clipboard) {
        const copy = document.createElement("button");
        copy.type = "button";
        copy.className = "btn primary small";
        const label = document.createElement("span");
        label.textContent = "Copy link";
        copy.append(icon("copy"), label);
        copy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(link.url);
            label.textContent = "Copied";
          } catch {
            url.select();
            label.textContent = "Select and copy";
          }
        });
        const actions = document.createElement("div");
        actions.className = "popover-actions";
        actions.append(copy);
        result.append(actions);
      }
      if (link.qr) {
        // The server's own SVG, from this same answer.
        const qr = document.createElement("div");
        qr.className = "share-qr";
        qr.innerHTML = link.qr;
        const hint = document.createElement("span");
        hint.textContent = "Scan to open it on a phone";
        qr.append(hint);
        result.append(qr);
      }
      result.append(note);
      form.replaceChildren(result);
      url.focus();
    });
  };

  // Sharing the folder itself: a popover in the header.
  for (const box of $$(".share-here")) {
    const form = $("form", box);
    shareForm(form, form.dataset.name);
    box.addEventListener("toggle", () => {
      if (!box.open) return;
      place(form);
      if (form.elements.expires) form.elements.expires.focus();
    });
    box.addEventListener("keydown", e => {
      if (e.key === "Escape" && box.open) {
        box.open = false;
        $("summary", box).focus();
      }
    });
    document.addEventListener("click", e => {
      if (box.open && !box.contains(e.target)) box.open = false;
    });
  }

  // Sharing the folder with people: a popover in the header, whose errors
  // show in place.
  for (const box of $$(".people-here")) {
    const pop = $(".popover", box);
    const form = $(".people-form", box);
    const error = $(".popover-error", form);
    box.addEventListener("toggle", () => {
      if (!box.open) return;
      place(pop);
      form.elements.user.focus();
    });
    box.addEventListener("keydown", e => {
      if (e.key === "Escape" && box.open) {
        box.open = false;
        $("summary", box).focus();
      }
    });
    document.addEventListener("click", e => {
      if (box.open && !box.contains(e.target)) box.open = false;
    });
    const submit = $("button[type=submit]", form);
    form.addEventListener("submit", async e => {
      e.preventDefault();
      submit.disabled = true;
      let resp = null;
      let status = 0;
      try {
        resp = await fetch(form.getAttribute("action"), { method: "POST", body: new URLSearchParams(new FormData(form)) });
        status = resp.status;
      } catch {
        status = 0;
      }
      submit.disabled = false;
      if (status === 201) {
        const share = await resp.json();
        location.assign(form.dataset.folder + "?granted=" + encodeURIComponent(share.user));
        return;
      }
      error.textContent = (await detailOf(resp)) || {
        0: "The connection was lost. Try again.",
        401: "You were signed out. Sign in and try again.",
        403: "You may not share this folder.",
        404: "There is no such user, or the folder is gone.",
        409: "You share too many folders. Stop sharing some under Shared first.",
      }[status] || `It could not be shared (error ${status}).`;
      error.hidden = false;
      form.elements.user.select();
    });
  }

  // Moving and copying entries to another folder: on success, the folder's
  // page says where they went.
  const moveFailed = {
    0: "The connection was lost. Try again.",
    400: "Name the folder as a path, such as /photos/2024.",
    401: "You were signed out. Sign in and try again.",
    403: "You may not do that there.",
    404: "There is no such folder.",
    409: "Something with this name is in that folder already, or is being uploaded.",
  };
  const moveForm = form => {
    const error = $(".popover-error", form);
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const op = e.submitter && e.submitter.value === "move" ? "move" : "copy";
      const body = new URLSearchParams(new FormData(form));
      body.set("op", op);
      const buttons = $$("button", form);
      for (const b of buttons) b.disabled = true;
      let resp = null;
      let status = 0;
      try {
        resp = await fetch(form.getAttribute("action"), { method: "POST", body });
        status = resp.status;
      } catch {
        status = 0;
      }
      for (const b of buttons) b.disabled = false;
      if (status === 201) {
        location.assign(form.getAttribute("action") + `?${op === "move" ? "moved" : "copied"}=${body.getAll("pick").length}` +
          "&to=" + encodeURIComponent(form.elements.into.value.trim()));
        return;
      }
      error.textContent = (await detailOf(resp)) || moveFailed[status] || `It could not be ${op === "move" ? "moved" : "copied"} (error ${status}).`;
      error.hidden = false;
    });
  };

  // Rename, move, share and delete: a popover for each entry, made from a
  // template.
  const itemForms = $("#item-actions");
  if (itemForms) {
    const failed = {
      rename: {
        0: "The connection was lost. Try again.",
        400: "Names cannot be empty or very long, start with a dot, or contain /, \\ or control characters.",
        401: "You were signed out. Sign in and try again.",
        403: "You may not rename this.",
        404: "It is no longer here. Reload the page.",
        409: "Something with this name already exists here, or one of them is being uploaded.",
      },
      delete: {
        0: "The connection was lost. Try again.",
        401: "You were signed out. Sign in and try again.",
        403: "You may not delete this, or something in it.",
        404: "It is no longer here. Reload the page.",
        409: "It, or something in it, is being uploaded right now, or another disk is mounted in it.",
      },
    };
    let open = null;
    const close = focus => {
      if (!open) return;
      open.pop.remove();
      open.link.setAttribute("aria-expanded", "false");
      if (focus) open.link.focus();
      open = null;
    };
    const show = link => {
      const name = link.dataset.item;
      const isDir = link.dataset.dir === "true";
      const pop = document.createElement("div");
      pop.className = "popover item-pop";
      pop.setAttribute("role", "dialog");
      pop.setAttribute("aria-label", link.getAttribute("aria-label"));
      pop.append(itemForms.content.cloneNode(true));
      for (const form of $$("form", pop)) {
        const kind = form.dataset.kind;
        if (kind === "favorite") {
          // Shown, as the template has it, to visitors who are signed in;
          // it is sent as a plain form, and the page comes back.
          const on = link.dataset.favorite === "true";
          form.elements.path.value = link.dataset.path;
          form.elements.action.value = on ? "remove" : "add";
          $("span", form).textContent = on ? "Remove from favorites" : "Add to favorites";
          continue;
        }
        form.hidden = link.dataset[kind] !== "true";
        if (kind === "share") {
          form.elements.path.value = link.dataset.path;
          // Only folders take uploads.
          $(".share-kind", form).hidden = !isDir;
          shareForm(form, name);
          continue;
        }
        if (kind === "move") {
          form.elements.pick.value = name;
          $("button[value=move]", form).hidden = link.dataset.delete !== "true";
          moveForm(form);
          continue;
        }
        const error = $(".popover-error", form);
        const submit = $("button[type=submit]", form);
        form.elements[kind].value = name;
        form.addEventListener("submit", async e => {
          e.preventDefault();
          const to = kind === "rename" ? form.elements.to.value.trim() : "";
          if (kind === "rename" && to === name) {
            close(true);
            return;
          }
          let status = 400;
          let resp = null;
          if (kind === "delete" || to !== "") {
            const body = new URLSearchParams(new FormData(form));
            if (kind === "rename") body.set("to", to);
            submit.disabled = true;
            try {
              resp = await fetch(form.action, { method: "POST", body });
              status = resp.status;
            } catch {
              status = 0;
            }
            submit.disabled = false;
          }
          if (status === 201 || status === 204) {
            // A deletion that went to the trash can be undone.
            const ids = resp.headers.get("Goftp-Trash-Ids");
            location.assign(form.action + (kind === "rename" ? "?renamed=" + encodeURIComponent(to)
              : "?deleted=1" + (ids ? "&undo=" + encodeURIComponent(ids.split(",")[0].trim()) : "")));
            return;
          }
          error.textContent = (await detailOf(resp)) || failed[kind][status] || `It could not be ${kind}d (error ${status}).`;
          error.hidden = false;
          if (kind === "rename") form.elements.to.select();
        });
      }
      const keep = $("form[data-kind=delete]", pop).dataset.trash;
      $(".delete-note", pop).textContent = keep
        ? `Move ${isDir ? "the folder " : ""}“${name}” to the trash? It can be restored from there for ${keep}.`
        : isDir
          ? `Delete the folder “${name}” and everything in it? This cannot be undone.`
          : `Delete “${name}”? This cannot be undone.`;
      link.after(pop);
      // Upwards when it would end below the window and fits above.
      const box = pop.getBoundingClientRect();
      if (box.bottom > innerHeight && box.height < link.getBoundingClientRect().top) pop.classList.add("up");
      link.setAttribute("aria-expanded", "true");
      open = { pop, link };
      const to = $("input[name=to]", pop);
      if (link.dataset.rename === "true") {
        to.value = name;
        to.focus();
        // The name without its extension, ready to be typed over.
        const dot = isDir ? -1 : name.lastIndexOf(".");
        to.setSelectionRange(0, dot > 0 ? dot : name.length);
      } else if (link.dataset.move === "true") {
        $("form[data-kind=move] input[name=into]", pop).focus();
      } else if (link.dataset.share === "true") {
        $("form[data-kind=share] select", pop).focus();
      } else if (link.dataset.delete === "true") {
        $("form[data-kind=delete] button", pop).focus();
      } else {
        $("form[data-kind=favorite] button", pop).focus();
      }
    };
    document.addEventListener("click", e => {
      const link = e.target.closest && e.target.closest("a[data-item]");
      if (link) {
        e.preventDefault();
        const again = open && open.link === link;
        close(false);
        if (!again) show(link);
      } else if (open && !open.pop.contains(e.target)) {
        close(false);
      }
    });
    document.addEventListener("keydown", e => {
      if (e.key === "Escape" && open) close(true);
    });
  }

  // Folder fields suggest the folders in what was typed so far, or those
  // named like its last part.
  let folderList = null;
  let asked = "";
  let suggestTimer;
  const suggest = async field => {
    if (!folderList) {
      folderList = document.createElement("datalist");
      folderList.id = "folders";
      document.body.append(folderList);
    }
    const typed = field.value.trim();
    const cut = typed.lastIndexOf("/") + 1;
    const query = new URLSearchParams({ folders: "1", in: typed.slice(0, cut) || "/", q: typed.slice(cut) });
    if (query.toString() === asked) return;
    asked = query.toString();
    try {
      const resp = await fetch("/.search/?" + query, { headers: { Accept: "application/json" } });
      if (!resp.ok || asked !== query.toString()) return;
      const { results } = await resp.json();
      folderList.replaceChildren(...results.map(r => Object.assign(document.createElement("option"), { value: r.path })));
    } catch {
      // No suggestions, then.
    }
  };
  const folderField = e => e.target.matches && e.target.matches("input[list=folders]");
  document.addEventListener("focusin", e => {
    if (folderField(e)) suggest(e.target);
  });
  document.addEventListener("input", e => {
    if (!folderField(e)) return;
    clearTimeout(suggestTimer);
    suggestTimer = setTimeout(() => suggest(e.target), 150);
  });

  // Picking entries to act on them together: a bar below the list follows
  // the ticks. Its zip downloads as usual; its other forms say in place why
  // they failed, and on success the page says what happened.
  const picked = $("#picked");
  if (picked) {
    const boxes = $$("input[name=pick]");
    const all = $(".pick-all");
    const count = $(".picked-count", picked);
    const clear = $(".picked-clear", picked);
    const shown = b => !b.closest("tr").hidden;
    let last = null;
    const update = () => {
      const n = boxes.filter(b => b.checked).length;
      for (const b of boxes) b.closest("tr").classList.toggle("ticked", b.checked);
      // In the grid, every box shows once one is ticked.
      if (entries) entries.classList.toggle("picking", n > 0);
      picked.hidden = n === 0;
      count.textContent = `${n} picked`;
      clear.hidden = n === 0;
      const visible = boxes.filter(shown);
      all.checked = visible.length > 0 && visible.every(b => b.checked);
      all.indeterminate = n > 0 && !all.checked;
    };
    picked.classList.add("live");
    all.hidden = false;
    all.addEventListener("change", () => {
      for (const b of boxes.filter(shown)) b.checked = all.checked;
      update();
    });
    for (const [i, b] of boxes.entries()) {
      b.addEventListener("click", e => {
        // Shift-click ticks or unticks the run from the last one clicked.
        if (e.shiftKey && last !== null) {
          for (const other of boxes.slice(Math.min(last, i), Math.max(last, i) + 1).filter(shown)) other.checked = b.checked;
        }
        last = i;
        update();
      });
    }
    clear.addEventListener("click", () => {
      for (const b of boxes) b.checked = false;
      update();
    });
    // Browsers keep ticks across reloads.
    update();

    const pops = $$(".picked-pop", picked);
    for (const box of pops) {
      box.addEventListener("toggle", () => {
        if (!box.open) return;
        for (const other of pops) if (other !== box) other.open = false;
        place($(".popover", box));
        const field = $("input[name=into]", box) || $("button[type=submit]", box);
        field.focus();
      });
      box.addEventListener("keydown", e => {
        if (e.key === "Escape" && box.open) {
          box.open = false;
          $("summary", box).focus();
        }
      });
    }
    document.addEventListener("click", e => {
      for (const box of pops) if (box.open && !box.contains(e.target)) box.open = false;
    });

    const pickFailed = {
      0: "The connection was lost. Try again.",
      400: "Name the folder as a path, such as /photos/2024.",
      401: "You were signed out. Sign in and try again.",
      403: "You may not do that with all of them.",
      404: "One of them, or that folder, is no longer there. Reload the page.",
      409: "One of them is being uploaded right now, or its name is taken there.",
    };
    picked.addEventListener("submit", async e => {
      const op = e.submitter && e.submitter.name === "op" ? e.submitter.value : "";
      if (!op) return;
      e.preventDefault();
      const pop = e.submitter.closest(".popover");
      const error = $(".popover-error", pop);
      const body = new URLSearchParams(new FormData(picked));
      body.set("op", op);
      const action = picked.getAttribute("action");
      const buttons = $$("button", pop);
      for (const b of buttons) b.disabled = true;
      let resp = null;
      let status = 0;
      try {
        resp = await fetch(action, { method: "POST", body });
        status = resp.status;
      } catch {
        status = 0;
      }
      for (const b of buttons) b.disabled = false;
      const n = body.getAll("pick").length;
      if (status === 204 && op === "delete") {
        const ids = (resp.headers.get("Goftp-Trash-Ids") || "").split(",").map(id => id.trim()).filter(Boolean);
        location.assign(action + `?deleted=${n}` + (ids.length === 1 && n === 1 ? "&undo=" + encodeURIComponent(ids[0]) : ids.length ? "&trashed=1" : ""));
        return;
      }
      if (status === 201) {
        location.assign(action + `?${op === "move" ? "moved" : "copied"}=${n}&to=` + encodeURIComponent(body.get("into").trim()));
        return;
      }
      error.textContent = (await detailOf(resp)) || pickFailed[status] || `That failed (error ${status}).`;
      error.hidden = false;
    });
  }

  // Copy buttons, for temporary passwords and links shown once.
  for (const button of $$("button[data-copy]")) {
    const source = document.getElementById(button.dataset.copy);
    if (!source || !navigator.clipboard) continue;
    button.hidden = false;
    button.addEventListener("click", async () => {
      const label = button.lastChild;
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        label.textContent = "Copied";
      } catch {
        getSelection().selectAllChildren(source);
        label.textContent = "Select and copy";
      }
    });
  }

  // Confirmation popovers close on Escape and on clicks elsewhere.
  for (const box of $$("details.confirm")) {
    box.addEventListener("keydown", e => {
      if (e.key === "Escape" && box.open) {
        box.open = false;
        $("summary", box).focus();
      }
    });
    document.addEventListener("click", e => {
      if (box.open && !box.contains(e.target)) box.open = false;
    });
  }

  // Password fields: show/hide, and a warning while Caps Lock is on.
  for (const input of $$(".pw input")) {
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "pw-toggle";
    const show = visible => {
      input.type = visible ? "text" : "password";
      toggle.textContent = visible ? "Hide" : "Show";
      toggle.setAttribute("aria-label", visible ? "Hide password" : "Show password");
    };
    show(false);
    toggle.addEventListener("click", () => {
      show(input.type === "password");
      input.focus();
    });
    input.parentElement.append(toggle);

    const caps = input.closest(".field").querySelector(".caps");
    if (caps) {
      const check = e => {
        if (e.getModifierState) caps.hidden = !e.getModifierState("CapsLock");
      };
      input.addEventListener("keydown", check);
      input.addEventListener("keyup", check);
      input.addEventListener("blur", () => { caps.hidden = true; });
    }
  }

  // Choosing a new password: live hints.
  const next = $("input[name=new_password]");
  const confirm = $("input[name=confirm_password]");
  if (next && confirm) {
    const long = $("#hint-length");
    const same = $("#hint-match");
    const update = () => {
      long.classList.toggle("ok", [...next.value].length >= next.minLength);
      const match = confirm.value !== "" && confirm.value === next.value;
      same.classList.toggle("ok", match);
      confirm.setCustomValidity(confirm.value && !match ? "The new passwords do not match." : "");
    };
    next.addEventListener("input", update);
    confirm.addEventListener("input", update);
  }

  // Uploads: files chosen or dropped anywhere on the page are sent one by
  // one, with progress. They resume after a lost connection, and after a
  // reload once the same file is chosen again. Folders are created first,
  // with the files in them going into them.
  const form = $("#upload");
  if (!form) return;
  const picker = $("input[type=file]", form);
  const replace = $("input[name=replace]", form);
  // Upload links take files, but show nothing of the folder.
  const dropbox = form.dataset.dropbox === "true";
  const panel = $("#transfers");
  const overlay = $("#drop");
  let active = 0;
  let failed = 0;
  let done = 0;

  const heading = () => {
    let h = $("h2", panel);
    if (!h) {
      h = document.createElement("h2");
      panel.prepend(h);
    }
    h.replaceChildren();
    const text = document.createElement("span");
    if (active) {
      text.textContent = `Uploading… ${done} of ${done + failed + active} done`;
      h.append(text);
    } else if (done || failed) {
      text.textContent = failed ? `${done} uploaded, ${failed} failed` : `${done} uploaded`;
      const refresh = document.createElement("a");
      refresh.href = form.action;
      refresh.className = "btn small";
      refresh.textContent = dropbox ? "Start over" : "Refresh list";
      h.append(text, refresh);
    } else {
      text.textContent = "Unfinished uploads";
      h.append(text);
    }
    panel.hidden = false;
  };

  const row = (name, meta, id) => {
    const r = document.createElement("div");
    r.className = "transfer";
    const n = document.createElement("span");
    n.className = "transfer-name";
    n.textContent = name;
    const m = document.createElement("span");
    m.className = "transfer-meta";
    m.textContent = meta;
    r.append(icon(id), n, m);
    panel.append(r);
    return { r, m };
  };

  const reason = status => {
    switch (status) {
      case 0: return "The connection was lost.";
      case 400: return "This file name is not allowed.";
      case 401: return "You were signed out. Sign in and try again.";
      case 403:
        if (dropbox) return "This link no longer lets anyone send files.";
        return replace && !replace.checked ? "You may not upload this here." : "You may not upload or replace this here.";
      case 404: return dropbox ? "This link no longer works." : "This folder is no longer here.";
      case 410: return "This link was used as often as it may be.";
      case 409: return replace && !replace.checked
        ? "Already exists: tick “Replace files that already exist”, or rename it."
        : "A file or folder with this name exists or is being uploaded.";
      case 413: return "The file is too large.";
      case 507: return "The server is out of disk space. What arrived is kept: choose the file again later.";
      default: return `Upload failed (error ${status}).`;
    }
  };

  // Uploads speak tus (tus.io): a POST to the folder starts one, PATCH
  // requests send it in parts, and HEAD says how much arrived. Unfinished
  // uploads are remembered per file in this browser.
  const folder = form.getAttribute("action");
  const part = 64 << 20;
  const storePrefix = dir => "goftp-upload\n" + dir + "\n";
  const store = {
    key: (file, replacing, dir) => storePrefix(dir) + [file.name, file.size, file.lastModified, replacing ? 1 : 0].join("\n"),
    get(key) {
      try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
    },
    set(key, value) {
      try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage disabled */ }
    },
    remove(key) {
      try { localStorage.removeItem(key); } catch { /* storage disabled */ }
    },
    keys() {
      try { return Object.keys(localStorage).filter(k => k.startsWith(storePrefix(folder))); } catch { return []; }
    },
  };
  const base64 = s => btoa(Array.from(new TextEncoder().encode(s), b => String.fromCharCode(b)).join(""));

  // request sends one request of the upload t. It resolves with the answer,
  // with status 0 when the connection failed or the request was cancelled.
  const request = (t, method, url, headers, body, onProgress) => new Promise(resolve => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url);
    xhr.setRequestHeader("Tus-Resumable", "1.0.0");
    for (const [k, v] of Object.entries(headers || {})) xhr.setRequestHeader(k, v);
    if (onProgress) xhr.upload.addEventListener("progress", e => onProgress(e.loaded));
    for (const type of ["load", "error", "abort", "timeout"]) xhr.addEventListener(type, () => resolve(xhr));
    t.xhr = xhr;
    xhr.send(body || null);
  });
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

  // discard cancels an upload on the server; a request still writing it
  // is cut off soon.
  const discard = async url => {
    for (let i = 0; i < 10; i++) {
      const res = await request({}, "DELETE", url);
      if (res.status !== 423 && res.status !== 0) return;
      await sleep(1000);
    }
  };

  // pause waits before the next try, longer after each failure, and stops
  // waiting when the browser is back online or the upload is cancelled.
  const pause = (t, failures) => new Promise(resolve => {
    let left = Math.min(30, 2 ** (failures - 1));
    let timer;
    const stop = () => {
      clearTimeout(timer);
      removeEventListener("online", stop);
      resolve();
    };
    const tick = () => {
      if (t.cancelled || left <= 0) return stop();
      t.m.textContent = `Connection lost. Trying again in ${left} s…`;
      left--;
      timer = setTimeout(tick, 1000);
    };
    addEventListener("online", stop);
    tick();
  });

  // send uploads file into the folder at the URL dir, showing it as label,
  // and resolves with whether it was stored.
  const send = async (file, dir, label) => {
    const replacing = Boolean(replace && replace.checked);
    const key = store.key(file, replacing, dir);
    for (const r of $$(".transfer.paused", panel)) {
      if (r.dataset.key === key) r.remove();
    }
    const t = row(label, human(file.size), "clock");
    const bar = document.createElement("progress");
    bar.max = 1;
    bar.value = 0;
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "icon-btn transfer-btn";
    cancel.setAttribute("aria-label", `Cancel uploading ${file.name}`);
    cancel.title = "Cancel";
    cancel.append(icon("x"));
    cancel.addEventListener("click", () => {
      t.cancelled = true;
      if (t.xhr) t.xhr.abort();
    });
    t.r.append(cancel, bar);
    const show = n => {
      bar.value = file.size ? n / file.size : 1;
      t.m.textContent = `${human(n)} of ${human(file.size)}`;
    };
    const finish = (ok, status) => {
      cancel.remove();
      t.r.classList.add(ok ? "done" : "failed");
      t.r.firstChild.replaceWith(icon(ok ? "check" : "alert"));
      t.m.textContent = ok ? human(file.size) : t.cancelled ? "Cancelled." : reason(status);
      return ok;
    };

    const saved = store.get(key);
    let url = saved && saved.url;
    let offset = null; // what the server has, once known
    let failures = 0;
    let restarted = false;
    for (;;) {
      if (t.cancelled) {
        if (url) discard(url);
        store.remove(key);
        return finish(false);
      }
      let res;
      const patching = url && offset !== null;
      if (!url) {
        let meta = "filename " + base64(file.name) + (replacing ? ",replace " + base64("1") : "");
        // The file keeps when it was last changed.
        if (file.lastModified > 0) meta += ",mtime " + base64(String(Math.floor(file.lastModified / 1000)));
        res = await request(t, "POST", dir, { "Upload-Length": String(file.size), "Upload-Metadata": meta });
        if (res.status === 201) {
          url = new URL(res.getResponseHeader("Location"), location.href).pathname;
          if (file.size === 0) return finish(true);
          store.set(key, { url, name: file.name, size: file.size });
          offset = 0;
          continue;
        }
      } else if (offset === null) {
        res = await request(t, "HEAD", url);
        if (res.status === 200) {
          offset = Number(res.getResponseHeader("Upload-Offset"));
          show(offset);
          continue;
        }
      } else {
        const start = offset;
        res = await request(t, "PATCH", url, { "Upload-Offset": String(start), "Content-Type": "application/offset+octet-stream" },
          file.slice(start, Math.min(file.size, start + part)), n => show(start + n));
        if (res.status === 204) {
          offset = Number(res.getResponseHeader("Upload-Offset"));
          failures = 0;
          show(offset);
          if (offset >= file.size) {
            store.remove(key);
            return finish(true);
          }
          continue;
        }
      }
      if (t.cancelled) continue;
      if (res.status === 404 && url && !restarted) {
        // Expired, or dropped as it could not be stored: start over once,
        // which also says why.
        store.remove(key);
        url = null;
        offset = null;
        restarted = true;
        continue;
      }
      const s = res.status;
      const passing = s === 0 || s === 408 || s === 423 || s === 429 || (s >= 500 && s !== 507) || (s === 409 && patching);
      if (!passing) {
        if (s !== 507) store.remove(key);
        return finish(false, s);
      }
      // Go on from what the server has.
      offset = null;
      if (++failures > 20) return finish(false, 0);
      await pause(t, failures);
    }
  };

  // Uploads into this folder that a reload or a closed tab cut off go on
  // once the same file is chosen again.
  (async () => {
    for (const key of store.keys()) {
      const saved = store.get(key);
      if (!saved || typeof saved.url !== "string") {
        store.remove(key);
        continue;
      }
      const res = await request({}, "HEAD", saved.url);
      if (res.status === 404) store.remove(key);
      if (res.status !== 200) continue;
      const arrived = Number(res.getResponseHeader("Upload-Offset"));
      const t = row(saved.name, `${human(arrived)} of ${human(saved.size)} arrived. Choose the file again to go on.`, "clock");
      t.r.classList.add("paused");
      t.r.dataset.key = key;
      const drop = document.createElement("button");
      drop.type = "button";
      drop.className = "btn small transfer-btn";
      drop.textContent = "Discard";
      drop.addEventListener("click", async () => {
        drop.disabled = true;
        await discard(saved.url);
        store.remove(key);
        t.r.remove();
        if (!$(".transfer", panel)) panel.hidden = true;
      });
      t.r.append(drop);
      heading();
    }
  })();

  // folderAt creates the folders on the way to the path dirs below this
  // one, unless they exist, and resolves with the last one's URL, or with
  // the status that stopped it. made remembers the folders of one upload.
  const folderAt = (dirs, made) => {
    if (!dirs.length) return Promise.resolve({ url: folder });
    const key = dirs.join("/");
    if (!made.has(key)) {
      made.set(key, (async () => {
        const parent = await folderAt(dirs.slice(0, -1), made);
        if (!parent.url) return parent;
        // Named as the server names it.
        const name = dirs[dirs.length - 1].trim();
        let status = 0;
        try {
          status = (await fetch(parent.url, { method: "POST", body: new URLSearchParams({ folder: name }) })).status;
        } catch {
          status = 0;
        }
        // 409: it exists already, and what goes into it is added.
        if (status !== 201 && status !== 409) return { status };
        return { url: parent.url + encodeURIComponent(name) + "/" };
      })());
    }
    return made.get(key);
  };

  // upload sends items, files with the folders they go into ({file, dirs}),
  // after creating the folders in folders, which may be empty.
  const upload = async (items, folders = []) => {
    if (!items.length && !folders.length) return;
    const banner = $("#uploaded");
    if (banner) banner.remove();
    active += items.length;
    heading();
    const made = new Map();
    for (const dirs of folders) {
      const at = await folderAt(dirs, made);
      if (!at.url) {
        row(dirs.join("/") + "/", reason(at.status), "alert").r.classList.add("failed");
        failed++;
        heading();
      }
    }
    for (const { file, dirs } of items) {
      const at = await folderAt(dirs, made);
      const label = [...dirs, file.name].join("/");
      let ok = false;
      if (at.url) {
        ok = await send(file, at.url, label);
      } else {
        row(label, reason(at.status), "alert").r.classList.add("failed");
      }
      active--;
      if (ok) done++;
      else failed++;
      heading();
    }
    if (!active && !failed) location.assign(form.action + "?uploaded=" + done);
  };

  picker.addEventListener("change", () => {
    const files = [...picker.files];
    picker.value = "";
    upload(files.map(file => ({ file, dirs: [] })));
  });

  // Choosing a folder: its files say where in it they are. Dotfiles,
  // which the server refuses, are left out.
  const folders = form.dataset.folders === "true";
  const folderPicker = $(".folder-picker", form);
  const skipped = n => {
    if (!n) return;
    row(`${n} hidden file${n === 1 ? "" : "s"} left out`, "Names starting with a dot are not uploaded.", "alert");
    heading();
  };
  if (folders && folderPicker && "webkitdirectory" in folderPicker) {
    const button = $(".dz-folder", form);
    button.hidden = false;
    button.addEventListener("click", () => folderPicker.click());
    folderPicker.addEventListener("change", () => {
      const items = [];
      let hidden = 0;
      for (const file of folderPicker.files) {
        const parts = (file.webkitRelativePath || file.name).split("/");
        if (parts.some(p => p.startsWith("."))) hidden++;
        else items.push({ file, dirs: parts.slice(0, -1) });
      }
      folderPicker.value = "";
      skipped(hidden);
      upload(items);
    });
  }

  addEventListener("beforeunload", e => {
    if (active) e.preventDefault();
  });

  const carriesFiles = e => e.dataTransfer && [...e.dataTransfer.types].includes("Files");
  let depth = 0;
  document.addEventListener("dragenter", e => {
    if (carriesFiles(e)) {
      depth++;
      overlay.hidden = false;
    }
  });
  document.addEventListener("dragleave", e => {
    if (carriesFiles(e) && --depth <= 0) {
      depth = 0;
      overlay.hidden = true;
    }
  });
  document.addEventListener("dragover", e => {
    if (carriesFiles(e)) e.preventDefault();
  });
  // Dropped folders are read entry by entry; the browser hands them out
  // in batches.
  const entriesOf = dir => new Promise(resolve => {
    const reader = dir.createReader();
    const all = [];
    const next = () => reader.readEntries(batch => {
      if (!batch.length) return resolve(all);
      all.push(...batch);
      next();
    }, () => resolve(all));
    next();
  });
  const fileOf = entry => new Promise(resolve => entry.file(resolve, () => resolve(null)));
  // walk gathers the files and folders of the dropped entry, which is in
  // the folders dirs of what was dropped, and counts the dotfiles left out.
  const walk = async (entry, dirs, found) => {
    if (entry.name.startsWith(".")) {
      found.hidden++;
    } else if (entry.isFile) {
      const file = await fileOf(entry);
      if (file) found.items.push({ file, dirs });
    } else if (entry.isDirectory) {
      const here = [...dirs, entry.name];
      found.folders.push(here);
      for (const e of await entriesOf(entry)) await walk(e, here, found);
    }
  };

  document.addEventListener("drop", async e => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    depth = 0;
    overlay.hidden = true;
    const found = { items: [], folders: [], hidden: 0 };
    // The entries have to be taken before the event ends.
    const entries = [];
    for (const item of e.dataTransfer.items) {
      const entry = item.webkitGetAsEntry && item.webkitGetAsEntry();
      if (entry && entry.isDirectory && !folders) {
        row(entry.name, "Folders cannot be uploaded here; drop the files inside it.", "alert").r.classList.add("failed");
        failed++;
        heading();
      } else if (entry && entry.isDirectory) {
        entries.push(entry);
      } else if (item.kind === "file") {
        const f = item.getAsFile();
        if (f) found.items.push({ file: f, dirs: [] });
      }
    }
    for (const entry of entries) await walk(entry, [], found);
    skipped(found.hidden);
    upload(found.items, found.folders);
  });
})();
