const $ = (selector) => document.querySelector(selector);
const loginView = $("#login-view");
const dashboardView = $("#dashboard-view");
const loadingView = $("#loading-view");
const logoutButton = $("#logout-button");
const notice = $("#notice");
let devices = [];

function bytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = Number(value) || 0;
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${amount.toLocaleString(undefined, { maximumFractionDigits: amount < 10 && unit ? 1 : 0 })} ${units[unit]}`;
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  let data;
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function showNotice(message, success = false) {
  notice.textContent = message;
  notice.classList.toggle("success", success);
  notice.classList.remove("hidden");
  window.setTimeout(() => notice.classList.add("hidden"), 4500);
}

function showLogin() {
  loadingView.classList.add("hidden");
  dashboardView.classList.add("hidden");
  loginView.classList.remove("hidden");
  logoutButton.classList.add("hidden");
}

async function showDashboard() {
  loginView.classList.add("hidden");
  loadingView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  logoutButton.classList.remove("hidden");
  try {
    const account = await request("/api/account");
    const label = $("#server-number-label");
    if (account.server_number) {
      label.textContent = `Server ${account.server_number}`;
      label.classList.remove("hidden");
    }
  } catch (_) {}
  await refresh();
}

function renderDevices(summary) {
  const container = $("#device-list");
  container.replaceChildren();
  $("#device-count").textContent = `${summary.devices.length} ${summary.devices.length === 1 ? "device" : "devices"}`;
  $("#empty-devices").classList.toggle("hidden", summary.devices.length > 0);
  container.classList.toggle("hidden", summary.devices.length === 0);
  const colors = ["", "green", "orange", "blue", "pink"];
  const icons = { Phone: "▯", Computer: "▱", Tablet: "▯", "TV & streaming": "▣", Gaming: "⌘", "Smart home": "⌂", Other: "◈" };
  const max = Math.max(...summary.devices.map((item) => item.download_bytes + item.upload_bytes), 1);
  for (const [index, device] of summary.devices.entries()) {
    const total = device.download_bytes + device.upload_bytes;
    const row = document.createElement("div");
    row.className = "device-row";
    const identity = document.createElement("div");
    identity.className = "device-ident";
    const avatar = document.createElement("span");
    avatar.className = `device-avatar ${colors[index % colors.length]}`;
    avatar.textContent = icons[device.category] || icons.Other;
    const labels = document.createElement("div");
    const name = document.createElement("div");
    name.className = "device-name";
    name.textContent = device.name;
    const type = document.createElement("div");
    type.className = "device-type";
    type.textContent = device.category;
    labels.append(name, type);
    identity.append(avatar, labels);

    const meter = document.createElement("div");
    meter.className = "usage-meter";
    meter.setAttribute("aria-label", `${bytes(device.download_bytes)} downloaded, ${bytes(device.upload_bytes)} uploaded`);
    const down = document.createElement("span");
    down.className = "meter-download";
    down.style.width = `${total ? (device.download_bytes / total) * Math.max(12, (total / max) * 100) : 0}%`;
    const up = document.createElement("span");
    up.className = "meter-upload";
    up.style.width = `${total ? (device.upload_bytes / total) * Math.max(12, (total / max) * 100) : 0}%`;
    meter.append(down, up);

    const totalLabel = document.createElement("div");
    totalLabel.className = "device-total";
    totalLabel.textContent = bytes(total);
    const actions = document.createElement("div");
    actions.className = "device-actions";
    const edit = document.createElement("button");
    edit.className = "icon-button";
    edit.type = "button";
    edit.title = "Edit device";
    edit.setAttribute("aria-label", `Edit ${device.name}`);
    edit.textContent = "✎";
    edit.addEventListener("click", () => editDevice(device));
    const remove = document.createElement("button");
    remove.className = "icon-button delete";
    remove.type = "button";
    remove.title = "Remove device";
    remove.setAttribute("aria-label", `Remove ${device.name}`);
    remove.textContent = "×";
    remove.addEventListener("click", () => deleteDevice(device));
    actions.append(edit, remove);
    row.append(identity, meter, totalLabel, actions);
    container.append(row);
  }
}

function renderDeviceOptions() {
  const select = $("#usage-device");
  select.replaceChildren();
  if (!devices.length) {
    const option = new Option("Add a device first", "");
    select.add(option);
    $("#usage-form button").disabled = true;
    return;
  }
  $("#usage-form button").disabled = false;
  select.add(new Option("Choose a device", ""));
  for (const device of devices) select.add(new Option(device.name, device.id));
}

async function refresh() {
  const days = $("#range-select").value;
  const [summary, deviceData, plan] = await Promise.all([
    request(`/api/dashboard?days=${encodeURIComponent(days)}`),
    request("/api/devices"),
    request("/api/plan"),
  ]);
  $("#ad-plan").classList.toggle("hidden", plan.ad_free);
  $("#ad-free-state").classList.toggle("hidden", !plan.ad_free);
  if (!plan.ad_free) await loadAdUnit();
  devices = deviceData.devices;
  $("#total-used").textContent = bytes(summary.total_bytes);
  $("#total-down").textContent = bytes(summary.total_download_bytes);
  $("#total-up").textContent = bytes(summary.total_upload_bytes);
  $("#range-caption").textContent = `Across all devices · last ${days} days`;
  renderDevices(summary);
  renderDeviceOptions();
}

async function loadAdUnit() {
  const placement = $("#ad-unit");
  if (placement.dataset.loaded) return;
  let config;
  try {
    config = await request("/api/ads/config");
  } catch {
    $("#ad-fallback").textContent = "Ad configuration could not be loaded.";
    return;
  }
  if (!config.configured) return;

  const script = document.querySelector("script[data-netnest-adsense]");
  const render = () => {
    const ad = document.createElement("ins");
    ad.className = "adsbygoogle";
    ad.style.display = "block";
    ad.dataset.adClient = config.client_id;
    ad.dataset.adSlot = config.slot_id;
    ad.dataset.adFormat = "auto";
    ad.dataset.fullWidthResponsive = "true";
    placement.replaceChildren(ad);
    placement.classList.remove("hidden");
    $("#ad-fallback").classList.add("hidden");
    placement.dataset.loaded = "true";
    window.adsbygoogle = window.adsbygoogle || [];
    window.adsbygoogle.requestNonPersonalizedAds = 1;
    window.adsbygoogle.push({});
  };

  if (script) {
    if (script.dataset.loaded) render();
    else script.addEventListener("load", render, { once: true });
    return;
  }

  const adsense = document.createElement("script");
  adsense.async = true;
  adsense.crossOrigin = "anonymous";
  adsense.dataset.netnestAdsense = "true";
  adsense.src = `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${encodeURIComponent(config.client_id)}`;
  adsense.addEventListener("load", () => {
    adsense.dataset.loaded = "true";
    render();
  }, { once: true });
  adsense.addEventListener("error", () => {
    $("#ad-fallback").textContent = "The ad service could not be loaded.";
  }, { once: true });
  document.head.append(adsense);
}

$("#ad-free-button").addEventListener("click", async () => {
  const note = $("#billing-note");
  note.classList.remove("hidden", "success");
  note.textContent = "Connecting to secure checkout…";
  try {
    const result = await request("/api/billing/checkout", { method: "POST", body: "{}" });
    await refresh();
    note.classList.add("success");
    note.textContent = result.mode === "mock"
      ? "Demo only — no payment was processed. Ad-free mode is active for this server."
      : "Ad-free plan activated.";
  } catch (error) {
    note.textContent = error.message;
  }
});

async function editDevice(device) {
  const name = window.prompt("Device name", device.name);
  if (name === null) return;
  const category = window.prompt("Device type (Phone, Computer, Tablet, TV & streaming, Gaming, Smart home, Other)", device.category);
  if (category === null) return;
  const key = window.prompt("WireGuard public key (leave empty to unlink)", device.wg_public_key || "");
  if (key === null) return;
  try {
    await request(`/api/devices/${device.id}`, {
      method: "PATCH",
      body: JSON.stringify({ name, category, wg_public_key: key }),
    });
    await refresh();
    showNotice("Device updated.", true);
  } catch (error) { showNotice(error.message); }
}

async function deleteDevice(device) {
  if (!window.confirm(`Remove ${device.name} and its recorded usage?`)) return;
  try {
    await request(`/api/devices/${device.id}`, { method: "DELETE" });
    await refresh();
    showNotice("Device and its usage history removed.", true);
  } catch (error) { showNotice(error.message); }
}

let authMode = "login";

function setAuthMode(mode) {
  authMode = mode;
  const signup = mode === "signup";
  $("#login-fields").classList.toggle("hidden", signup);
  $("#signup-fields").classList.toggle("hidden", !signup);
  $("#login-tab").classList.toggle("active", !signup);
  $("#signup-tab").classList.toggle("active", signup);
  $("#login-tab").setAttribute("aria-selected", String(!signup));
  $("#signup-tab").setAttribute("aria-selected", String(signup));
  $("#auth-title").textContent = signup ? "Create your account" : "Welcome home";
  $("#auth-description").textContent = signup
    ? "Verify your email to receive your server number."
    : "Sign in to your family's dashboard.";
  $("#auth-submit").innerHTML = signup
    ? 'Create account <span aria-hidden="true">→</span>'
    : 'Sign in <span aria-hidden="true">→</span>';
  $("#login-error").textContent = "";
}

$("#login-tab").addEventListener("click", () => setAuthMode("login"));
$("#signup-tab").addEventListener("click", () => setAuthMode("signup"));

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#login-error").textContent = "";
  try {
    if (authMode === "signup") {
      const result = await request("/api/signup", {
        method: "POST",
        body: JSON.stringify({
          email: $("#signup-email").value,
          password: $("#signup-password").value,
        }),
      });
      $("#login-error").className = "form-error success";
      $("#login-error").textContent = result.message || "Check your email to verify the account.";
      $("#signup-email").value = "";
      $("#signup-password").value = "";
      return;
    }
    await request("/api/login", {
      method: "POST",
      body: JSON.stringify({
        email: $("#email").value,
        password: $("#password").value,
      }),
    });
    $("#password").value = "";
    await showDashboard();
  } catch (error) {
    $("#login-error").className = "form-error";
    $("#login-error").textContent = error.message;
  }
});

logoutButton.addEventListener("click", async () => {
  try { await request("/api/logout", { method: "POST", body: "{}" }); } finally { showLogin(); }
});

$("#range-select").addEventListener("change", () => refresh().catch((error) => showNotice(error.message)));

$("#device-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await request("/api/devices", {
      method: "POST",
      body: JSON.stringify({
        name: $("#device-name").value,
        category: $("#device-category").value,
        wg_public_key: $("#device-key").value,
      }),
    });
    $("#device-form").reset();
    await refresh();
    showNotice("Device added.", true);
  } catch (error) { showNotice(error.message); }
});

$("#usage-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const megabyte = 1_000_000;
    await request("/api/usage", {
      method: "POST",
      body: JSON.stringify({
        device_id: Number($("#usage-device").value),
        day: $("#usage-date").value,
        download_bytes: Math.round(Number($("#usage-download").value) * megabyte),
        upload_bytes: Math.round(Number($("#usage-upload").value) * megabyte),
      }),
    });
    $("#usage-download").value = "0";
    $("#usage-upload").value = "0";
    await refresh();
    showNotice("Usage saved.", true);
  } catch (error) { showNotice(error.message); }
});

$("#usage-date").value = new Date().toISOString().slice(0, 10);
request("/api/session")
  .then((session) => session.authenticated ? showDashboard() : showLogin())
  .catch(() => showLogin());
