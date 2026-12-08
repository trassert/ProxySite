/**
 * MTProto Proxy Hub - Frontend JavaScript
 * Handles voting, copy, and dynamic updates
 */

const PING_ICON_PATHS = {
  ok: "M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41L9 16.17z",
  warning:
    "M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67V7z",
  fallback:
    "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z",
  failed:
    "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z",
  pending:
    "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8z",
};

function pingIcon(status, isFallback = false) {
  const path =
    PING_ICON_PATHS[isFallback ? "fallback" : status] ||
    PING_ICON_PATHS.pending;
  return `<svg class="icon" viewBox="0 0 24 24" width="16" height="16"><path d="${path}"/></svg>`;
}

function escapeHtml(value) {
  const div = document.createElement("div");
  div.textContent = value;
  return div.innerHTML;
}

function formatApiError(detail, fallback = "Request failed") {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => item?.msg || item?.message)
      .filter(Boolean)
      .join(", ");
  }
  return fallback;
}

function updateProxyAddressMasks() {
  document.querySelectorAll(".proxy-address").forEach((address) => {
    address.classList.toggle(
      "is-scrollable",
      address.scrollWidth > address.clientWidth,
    );
  });
}

// ============================================
// Language Switcher
// ============================================

function openLangDialog() {
  document.getElementById("lang-dialog").classList.add("open");
  document.body.style.overflow = "hidden";
}

async function setLang(lang) {
  try {
    const response = await fetch(`./api/lang?lang=${encodeURIComponent(lang)}`, {
      method: "POST",
    });
    const data = await response.json();
    if (data.success) {
      // Update active state in dialog
      document.querySelectorAll(".lang-option").forEach((btn) => {
        const isActive = btn.dataset.lang === lang;
        btn.classList.toggle("active", isActive);
        const icon = btn.querySelector("svg");
        if (icon) icon.remove();
        if (isActive) {
          btn.insertAdjacentHTML(
            "beforeend",
            '<svg class="icon" viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41L9 16.17z"/></svg>'
          );
        }
      });
      // Reload page to apply new language
      setTimeout(() => location.reload(), 100);
    }
  } catch (error) {
    console.error("Language change failed:", error);
    showSnackbar("Failed to change language");
  }
}

// ============================================
// Theme Toggle
// ============================================

function toggleTheme() {
  const html = document.documentElement;
  const isDark = html.classList.contains("dark");

  if (isDark) {
    html.classList.remove("dark");
    localStorage.setItem("theme", "light");
  } else {
    html.classList.add("dark");
    localStorage.setItem("theme", "dark");
  }
}

// ============================================
// Snackbar
// ============================================

function t(key, fallback = key) {
  if (!window.translations) return fallback;
  const keys = key.split(".");
  let result = window.translations;
  for (const k of keys) {
    if (result[k] === undefined) return fallback;
    result = result[k];
  }
  return result;
}

const snackbarQueue = [];
let snackbarActive = false;
const SNACKBAR_MAX_QUEUE = 15;

function showSnackbar(message, duration = 2000) {
  // Try to translate if message matches a known key path, otherwise use as raw string
  const translatedMessage = t(message, message);
  
  // Skip duplicate already queued or currently showing
  for (let i = 0; i < snackbarQueue.length; i++) {
    if (snackbarQueue[i].message === translatedMessage) return;
  }
  if (snackbarActive) {
    const shown = document.querySelector('.snackbar.show');
    if (shown && shown.textContent === translatedMessage) return;
  }

  // Trim excess queue
  if (snackbarQueue.length >= SNACKBAR_MAX_QUEUE) {
    snackbarQueue.splice(0, snackbarQueue.length - SNACKBAR_MAX_QUEUE + 1);
  }

  snackbarQueue.push({ message: translatedMessage, duration });
  if (snackbarActive) return;

  snackbarActive = true;
  const item = snackbarQueue.shift();
  const snackbar = document.createElement("div");
  snackbar.className = "snackbar";
  snackbar.textContent = item.message;
  document.body.appendChild(snackbar);

  requestAnimationFrame(() => {
    snackbar.classList.add("show");
  });

  setTimeout(() => {
    snackbar.classList.remove("show");
    setTimeout(() => {
      snackbar.remove();
      snackbarActive = false;
      if (snackbarQueue.length) {
        const next = snackbarQueue.shift();
        showSnackbar(next.message, next.duration);
      }
    }, 300);
  }, item.duration);
}

// ============================================
// Voting
// ============================================

async function vote(proxyId, voteType) {
  const btn = document.querySelector(
    `[data-proxy-id="${proxyId}"][data-vote="${voteType}"]`,
  );
  if (!btn) return;

  btn.classList.add("loading");

  try {
    const response = await fetch("./api/vote", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        proxy_id: proxyId,
        vote_type: voteType,
      }),
    });

    const data = await response.json();

    if (response.ok) {
      // Update counts
      const card = btn.closest(".proxy-card");
      const likeBtn = card.querySelector('[data-vote="like"]');
      const dislikeBtn = card.querySelector('[data-vote="dislike"]');

      likeBtn.querySelector(".count").textContent = data.likes;
      dislikeBtn.querySelector(".count").textContent = data.dislikes;

      // Reflect the resulting vote state (clicking again removes the vote)
      likeBtn.classList.toggle("active", data.vote === "like");
      dislikeBtn.classList.toggle("active", data.vote === "dislike");

      if (data.vote === "like") {
        showSnackbar("snackbars.liked");
      } else if (data.vote === "dislike") {
        showSnackbar("snackbars.disliked");
      } else {
        showSnackbar("snackbars.vote_removed");
      }

      // Re-sort by likes immediately - move card to its new position
      const currentSort =
        new URLSearchParams(window.location.search).get("sort") || "likes";
      if (
        currentSort === "likes" &&
        data.position !== null &&
        data.position >= 0
      ) {
        await moveProxyCardToPosition(proxyId, data.position);
      }
    } else {
      showSnackbar(formatApiError(data.detail, t("snackbars.unknown_error")));
    }
  } catch (error) {
    console.error("Vote error:", error);
    showSnackbar("snackbars.network_error");
  } finally {
    btn.classList.remove("loading");
  }
}

// ============================================
// Copy to clipboard
// ============================================

async function copyLink(link, element) {
  try {
    await navigator.clipboard.writeText(link);
    element.classList.add("copy-success");
    setTimeout(() => element.classList.remove("copy-success"), 300);
    showSnackbar("Link copied!");
  } catch (error) {
    // Fallback for browsers without the Clipboard API
    const textarea = document.createElement("textarea");
    textarea.value = link;
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const copied = document.execCommand("copy");
    document.body.removeChild(textarea);
    if (copied) {
      element.classList.add("copy-success");
      setTimeout(() => element.classList.remove("copy-success"), 300);
      showSnackbar("Link copied!");
    } else {
      showSnackbar("Could not copy link");
    }
  }
}

function openTelegramLink(link, event) {
  event.preventDefault();
  window.location.href = link;
}

// ============================================
// Sorting
// ============================================

function sortBy(sort) {
  const url = new URL(window.location);
  url.searchParams.set("sort", sort);
  window.location.href = url.toString();
}

function toggleFilter(category, button) {
  const url = new URL(window.location);
  const raw = url.searchParams.get("filter");
  const current = raw !== null ? raw.split(",").filter(Boolean) : ["ok"];
  const index = current.indexOf(category);
  if (index === -1) {
    current.push(category);
  } else {
    current.splice(index, 1);
  }
  url.searchParams.set("filter", current.join(","));
  window.location.href = url.toString();
}

// ============================================
// Dialog
// ============================================

function openDialog(dialogId) {
  const backdrop = document.getElementById(dialogId);
  if (backdrop) {
    backdrop.classList.add("open");
    document.body.style.overflow = "hidden";
  }
}

function closeDialog(dialogId) {
  const backdrop = document.getElementById(dialogId);
  if (backdrop) {
    backdrop.classList.remove("open");
    document.body.style.overflow = "";
  }
}

// Close on backdrop click
document.addEventListener("click", (e) => {
  if (e.target.classList.contains("dialog-backdrop")) {
    e.target.classList.remove("open");
    document.body.style.overflow = "";
  }
});

// Close on escape
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    const openBackdrop = document.querySelector(".dialog-backdrop.open");
    if (openBackdrop) {
      openBackdrop.classList.remove("open");
      document.body.style.overflow = "";
    }
  }
});

// ============================================
// Form handling
// ============================================

function switchTab(tabId) {
  // Update active tab button
  const tabs = document.querySelectorAll(".form-tab");
  tabs.forEach((tab) => {
    const isActive = tab.dataset.tab === tabId;
    tab.classList.toggle("active", isActive);
  });

  // Show/hide panels - explicitly set display
  const panels = document.querySelectorAll(".form-panel");
  panels.forEach((panel) => {
    if (panel.id === tabId) {
      panel.classList.remove("hidden");
      panel.style.display = "block";
    } else {
      panel.classList.add("hidden");
      panel.style.display = "none";
    }
  });
}

function toggleProxyType() {
  const type = document.getElementById("proxy-type")?.value;
  const port = document.getElementById("proxy-port");
  if (!port) return;
  port.value = type === "web" ? "443" : "";
  port.disabled = type === "web";
}

// ============================================
// Load user votes on page load
// ============================================

async function loadUserVotes() {
  try {
    const response = await fetch("./api/votes");
    const data = await response.json();
    
    if (data.votes) {
      for (const [proxyId, voteType] of Object.entries(data.votes)) {
        const btn = document.querySelector(
          `.proxy-card[data-proxy-id="${proxyId}"] [data-vote="${voteType}"]`
        );
        if (btn) btn.classList.add("active");
      }
    }
  } catch (error) {
    console.error("Failed to load votes:", error);
  }
}

// Load votes when page loads
document.addEventListener("DOMContentLoaded", loadUserVotes);
document.addEventListener("DOMContentLoaded", updateProxyAddressMasks);
window.addEventListener("resize", updateProxyAddressMasks);

// ============================================
// Trigger ping check
// ============================================

// ============================================
// Form submission for adding proxies
// ============================================

async function submitAddProxy() {
  const tabId = getActiveTab();
  const data = {};

  if (tabId === "manual-tab") {
    const server = document.getElementById("proxy-server")?.value?.trim();
    const port = document.getElementById("proxy-port")?.value?.trim();
    const secret = document.getElementById("proxy-secret")?.value?.trim();
    const note = document.getElementById("proxy-note")?.value?.trim();
    const proxyType = document.getElementById("proxy-type")?.value || "mtproto";

    if (!server || !port || !secret) {
      showSnackbar("Please fill all fields");
      return;
    }

    data.server = server;
    data.port = parseInt(port);
    data.secret = secret;
    data.proxy_type = proxyType;
    if (note) data.note = note;
  } else if (tabId === "links-tab") {
    const links = document.getElementById("proxy-links")?.value?.trim();
    if (!links) {
      showSnackbar("Please paste at least one proxy link");
      return;
    }
    data.links = links;
  } else {
    showSnackbar("Please select a tab");
    return;
  }

  const btn = document.querySelector('button[onclick*="submitAddProxy"]');
  if (btn) btn.classList.add("loading");

  try {
    const response = await fetch("./api/add-proxy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(data),
    });

    if (tabId === "links-tab") {
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let added = 0;

      const processEvent = (event) => {
        const line = event
          .split("\n")
          .find((value) => value.startsWith("data: "));
        if (!line) return;
        const item = JSON.parse(line.slice(6));
        if (item.type === "result") {
          if (item.status === "added") {
            added += 1;
            showSnackbar(`${item.address} added!`);
          } else if (item.status === "failed_checks") {
            showSnackbar(`${item.address} failed checks.`);
          } else {
            showSnackbar(`${item.address} already exists.`);
          }
        } else if (item.type === "error") {
          showSnackbar(item.message);
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        buffer += decoder.decode(value || new Uint8Array(), { stream: !done });
        const events = buffer.split("\n\n");
        buffer = events.pop();
        events.forEach(processEvent);
        if (done) break;
      }
      if (buffer.trim()) processEvent(buffer);
      if (added > 0) setTimeout(() => location.reload(), 500);
      return;
    }

    const result = await response.json();

    if (result.results?.length > 0) {
      result.results.forEach((item, index) => {
        setTimeout(() => {
          if (item.status === "added") {
            showSnackbar(`${item.address} added!`);
          } else if (item.status === "failed_checks") {
            showSnackbar(`${item.address} failed checks.`);
          } else {
            showSnackbar(`${item.address} already exists.`);
          }
        }, index * 3200);
      });
    } else if (result.added > 0) {
      showSnackbar(`Added ${result.added} proxy/proxies!`);
    }

    if (result.added > 0) {
      // Clear form - use value property not attribute
      const serverInput = document.getElementById("proxy-server");
      const portInput = document.getElementById("proxy-port");
      const secretInput = document.getElementById("proxy-secret");
      const noteInput = document.getElementById("proxy-note");
      const linksInput = document.getElementById("proxy-links");
      if (serverInput) serverInput.value = "";
      if (portInput) portInput.value = "";
      if (secretInput) secretInput.value = "";
      if (noteInput) noteInput.value = "";
      if (linksInput) linksInput.value = "";
      // Reload list
      setTimeout(() => location.reload(), 500);
    } else if (result.duplicates > 0 && !result.results?.length) {
      showSnackbar(`${result.duplicates} proxy/proxies already exist`);
    }

    if (result.errors?.length > 0) {
      showSnackbar(`Errors: ${result.errors.join(", ")}`);
    }
  } catch (error) {
    console.error("Submit error:", error);
    showSnackbar("Network error");
  } finally {
    if (btn) btn.classList.remove("loading");
  }
}

function getActiveTab() {
  const activeTab = document.querySelector(".form-tab.active");
  return activeTab?.dataset?.tab || "manual-tab";
}

async function editProxyNote(proxyId) {
  const card = document.querySelector(`[data-proxy-id="${proxyId}"]`);
  const currentNote = card?.querySelector(".proxy-note span")?.textContent || "";
  const note = prompt("Proxy note (leave empty to clear)", currentNote);
  if (note === null) return;

  const password = prompt("Enter admin password");
  if (password === null) return;

  try {
    const response = await fetch(`./api/proxies/${proxyId}/note`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, note: note.trim() || null }),
    });
    const data = await response.json();
    if (!response.ok) {
      showSnackbar(
        "Note update failed: " +
          formatApiError(data.detail, "Invalid password"),
      );
      return;
    }

    const titleGroup = card?.querySelector(".proxy-title-group");
    if (!titleGroup) return;
    titleGroup.querySelector(".proxy-note")?.remove();
    const noteMarkup = data.note
      ? `<div class="proxy-note"><span>${escapeHtml(data.note)}</span></div>`
      : "";
    titleGroup.insertAdjacentHTML("beforeend", noteMarkup);
    const editButton = card.querySelector(".note-edit-button");
    if (editButton) {
      editButton.title = data.note ? "Edit note" : "Add note";
      editButton.setAttribute("aria-label", editButton.title);
    }
    showSnackbar(data.note ? "Note updated" : "Note cleared");
  } catch (error) {
    console.error("Note update error:", error);
    showSnackbar("Network error");
  }
}

async function checkPing(proxyId) {
  const card = document.querySelector(`[data-proxy-id="${proxyId}"]`);
  if (!card) return;

  const badge = card.querySelector(".ping-badge");
  if (!badge) return;

  badge.className = "ping-badge pending";
  badge.innerHTML = `
    <svg class="icon" viewBox="0 0 24 24" width="16" height="16">
      <path d="M12,4V2A10,10 0 0,0 2,12H4A8,8 0 0,1 12,4Z">
        <animateTransform attributeName="transform" type="rotate" from="0 12 12" to="360 12 12" dur="1s" repeatCount="indefinite"/>
      </path>
    </svg>
    Checking...
  `;

  try {
    const response = await fetch(`./api/ping/${proxyId}`, { method: "POST" });
    const data = await response.json();

    // Determine badge class based on status and fallback
    let badgeClass = data.status;
    if (data.is_fallback) {
      badgeClass = "fallback";
    }
    badge.className = `ping-badge ${badgeClass}`;

    const statusText =
      data.status === "failed" ? "Down" : `${data.ping_ms || ""}ms`;

    badge.innerHTML = `
      ${pingIcon(data.status, data.is_fallback)}
      ${statusText}
    `;

    // Update stats bar
    await updateStats();

    // Smart re-sort: only refresh if position actually changed
    const currentSort =
      new URLSearchParams(window.location.search).get("sort") || "likes";
    if (currentSort === "ping") {
      await updateProxyIfPositionChanged(proxyId);
    } else {
      showSnackbar(
        data.is_fallback ? "TCP fallback OK" : `Ping: ${data.status}`,
      );
    }
  } catch (error) {
    badge.className = "ping-badge failed";
    badge.innerHTML = `${pingIcon("failed")} Error`;
    showSnackbar("Ping check failed");
  }
}

/**
 * Update proxy and only refresh list if position changed.
 * Prevents unnecessary DOM reflows and flickering.
 */
async function updateProxyIfPositionChanged(proxyId) {
  try {
    // Get current position of proxy in the list
    const oldPosition = Array.from(
      document.querySelectorAll(".proxy-card"),
    ).findIndex((card) => parseInt(card.dataset.proxyId) === proxyId);

    if (oldPosition === -1) return;

    // Fetch new sorted list
    const response = await fetch(`./api/proxies?sort=ping&limit=100`);
    const data = await response.json();

    // Find new position of proxy in the new list
    const newPosition = data.proxies.findIndex((p) => p.id === proxyId);

    // If position hasn't changed, don't refresh
    if (oldPosition === newPosition) {
      showSnackbar("Ping updated");
      return;
    }

    // If position changed, refresh list
    await refreshProxyList("ping");
  } catch (error) {
    console.error("Failed to check position change:", error);
    // Fallback: refresh anyway
    await refreshProxyList("ping");
  }
}

// ============================================
// QR Code
// ============================================

async function updateStats() {
  try {
    const response = await fetch("./api/stats");
    const data = await response.json();

    // Update stat chips
    const statChips = document.querySelectorAll(".stat-chip");
    statChips.forEach((chip) => {
      const valueSpan = chip.querySelector(".value");
      if (!valueSpan) return;

      if (chip.textContent.includes("proxies")) {
        valueSpan.textContent = data.total_proxies;
      } else if (chip.textContent.includes("likes")) {
        valueSpan.textContent = data.total_likes;
      } else if (chip.textContent.includes("online")) {
        valueSpan.textContent = data.online_count || 0;
      } else if (chip.textContent.includes("avg")) {
        if (data.avg_ping_ms) {
          valueSpan.textContent = `${data.avg_ping_ms}ms`;
        }
      }
    });
  } catch (error) {
    console.error("Failed to update stats:", error);
  }
}

async function refreshProxyList(sortBy = "likes") {
  try {
    const response = await fetch(`./api/proxies?sort=${sortBy}&limit=100`);
    const data = await response.json();

    const proxyList = document.querySelector(".proxy-list");
    if (!proxyList) return;

    // Clear current list
    proxyList.innerHTML = "";

    // Render new proxies
    data.proxies.forEach((proxy) => {
      const card = createProxyCard(proxy);
      proxyList.appendChild(card);
    });
    updateProxyAddressMasks();

    // Re-load user votes
    await loadUserVotes();
  } catch (error) {
    console.error("Failed to refresh proxy list:", error);
  }
}

function createProxyCard(proxy) {
  const card = document.createElement("article");
  card.className = `proxy-card${proxy.pinned ? " pinned" : ""}`;
  card.dataset.proxyId = proxy.id;

  // Determine badge class based on status and fallback
  let badgeClass = proxy.ping_status;
  if (proxy.is_fallback) {
    badgeClass = "fallback";
  }

  const isWebProxy = proxy.proxy_type === "web";
  const webIcon = isWebProxy
    ? '<svg class="web-proxy-icon" viewBox="0 0 24 24" aria-label="Internet" role="img"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm6.92 9h-3.04a15.7 15.7 0 0 0-1.18-5.02A8.03 8.03 0 0 1 18.92 11ZM12 4c.83 1.2 1.55 3.67 1.83 7h-3.66C10.45 7.67 11.17 5.2 12 4ZM9.3 5.98A15.7 15.7 0 0 0 8.12 11H5.08a8.03 8.03 0 0 1 4.22-5.02ZM5.08 13h3.04c.2 1.86.62 3.58 1.18 5.02A8.03 8.03 0 0 1 5.08 13ZM12 20c-.83-1.2-1.55-3.67-1.83-7h3.66c-.28 3.33-1 5.8-1.83 7Zm2.7-1.98A15.7 15.7 0 0 0 15.88 13h3.04a8.03 8.03 0 0 1-4.22 5.02Z" /></svg>'
    : "";
  const noteMarkup = proxy.note
    ? `<div class="proxy-note"><span>${escapeHtml(proxy.note)}</span></div>`
    : "";
  const pingText =
    proxy.ping_status === "failed"
      ? "Down"
      : proxy.ping_status === "pending"
        ? "Pending"
        : `${proxy.ping_ms ?? 0}ms`;
  const pingBadgeContent = `${pingIcon(proxy.ping_status, proxy.is_fallback)} ${pingText}`;
  const telegramLink = isWebProxy
    ? `tg://webproxy?server=${proxy.server}&secret=${proxy.secret}`
    : `tg://proxy?server=${proxy.server}&port=${proxy.port}&secret=${proxy.secret}`;

  card.innerHTML = `
    <div class="proxy-header">
      <div class="proxy-title-group">
        <h2 class="proxy-server"><span class="proxy-address">${proxy.server}<span class="proxy-port">:${proxy.port}</span></span>${webIcon}</h2>
        ${noteMarkup}
      </div>
      <button class="ping-badge ${badgeClass}" onclick="checkPing(${proxy.id})" title="Click to refresh">
        ${pingBadgeContent}
      </button>
    </div>

    <div class="proxy-secret">${proxy.secret}</div>

    <div class="proxy-actions">
      <div class="vote-buttons">
        <button 
          class="vote-btn like" 
          data-proxy-id="${proxy.id}" 
          data-vote="like"
          onclick="vote(${proxy.id}, 'like')"
        >
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M1 21h4V9H1v12zm22-11c0-1.1-.9-2-2-2h-6.31l.95-4.57.03-.32c0-.41-.17-.79-.44-1.06L14.17 1 7.59 7.59C7.22 7.95 7 8.45 7 9v10c0 1.1.9 2 2 2h9c.83 0 1.54-.5 1.84-1.22l3.02-7.05c.09-.23.14-.47.14-.73v-2z"/></svg>
          <span class="count">${proxy.likes}</span>
        </button>
        <button 
          class="vote-btn dislike" 
          data-proxy-id="${proxy.id}" 
          data-vote="dislike"
          onclick="vote(${proxy.id}, 'dislike')"
        >
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M15 3H6c-.83 0-1.54.5-1.84 1.22l-3.02 7.05c-.09.23-.14.47-.14.73v2c0 1.1.9 2 2 2h6.31l-.95 4.57-.03.32c0 .41.17.79.44 1.06L9.83 23l6.59-6.59c.36-.36.58-.86.58-1.41V5c0-1.1-.9-2-2-2zm4 0v12h4V3h-4z"/></svg>
          <span class="count">${proxy.dislikes}</span>
        </button>
        <button class="pin-button ${proxy.pinned ? "pinned" : ""}" onclick="togglePin(${proxy.id}, ${proxy.pinned ? "false" : "true"})" title="${proxy.pinned ? "Unpin proxy" : "Pin proxy"}">
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M17 3H7c-1.1 0-1.99.9-1.99 2L5 21l7-3 7 3V5c0-1.1-.9-2-2-2z"/></svg>
        </button>
        <button class="note-edit-button" type="button" onclick="editProxyNote(${proxy.id})" title="${proxy.note ? "Edit note" : "Add note"}" aria-label="${proxy.note ? "Edit note" : "Add note"}">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25ZM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34a.9959.9959 0 0 0-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83Z"/></svg>
        </button>
      </div>

      <div class="link-buttons">
        <a 
          href="${telegramLink}"
          data-link="${telegramLink}"
          onclick="openTelegramLink(this.dataset.link, event)"
          class="link-btn"
        >
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M9.78 18.65l.28-4.23 7.68-6.92c.34-.31-.07-.46-.52-.19L7.74 13.3 3.64 12c-.88-.25-.89-.86.2-1.3l15.97-6.16c.73-.33 1.43.18 1.15 1.3l-2.72 12.81c-.19.91-.74 1.13-1.5.71L12.6 16.3l-1.99 1.93c-.23.23-.42.42-.83.42z"/></svg>
          Open
        </a>
        <button 
          class="link-btn" 
          data-link="${telegramLink}"
          onclick="copyLink(this.dataset.link, this)"
        >
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>
          Copy
        </button>
        <button 
          class="link-btn" 
          onclick="showQRCode('${proxy.server}', '${proxy.port}', '${proxy.secret}', '${proxy.proxy_type}')"
        >
          <svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M3 11h8V3H3v8zm2-6h4v4H5V5zm8-2v8h8V3h-8zm6 6h-4V5h4v4zM3 21h8v-8H3v8zm2-6h4v4H5v-4zm8-2v8h8v-8h-8zm6 6h-4v-4h4v4z"/></svg>
          QR
        </button>
      </div>
    </div>
  `;

  return card;
}

function togglePin(proxyId, pinned) {
  const password = prompt("Enter admin password");
  if (password === null) {
    return;
  }
  setPin(proxyId, pinned, password);
}

async function setPin(proxyId, pinned, password) {
  try {
    const response = await fetch(`./api/proxies/${proxyId}/pin`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ password, pinned }),
    });

    if (!response.ok) {
      const data = await response.json();
      showSnackbar("Pin failed: " + (data.detail || "Invalid password"));
      return;
    }

    const data = await response.json();
    const card = document.querySelector(`[data-proxy-id="${proxyId}"]`);
    if (!card) return;

    const pinBtn = card.querySelector(".pin-button");
    if (pinBtn) {
      pinBtn.classList.toggle("pinned", data.pinned);
      pinBtn.title = data.pinned ? "Unpin proxy" : "Pin proxy";
      pinBtn.innerHTML = data.pinned
        ? `<svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M17 3H7c-1.1 0-1.99.9-1.99 2L5 21l7-3 7 3V5c0-1.1-.9-2-2-2z"/></svg>`
        : `<svg class="icon" viewBox="0 0 24 24" width="20" height="20"><path d="M17 3H7c-1.1 0-1.99.9-1.99 2L5 21l7-3 7 3V5c0-1.1-.9-2-2-2z"/></svg>`;
      pinBtn.setAttribute(
        "onclick",
        `togglePin(${proxyId}, ${data.pinned ? "false" : "true"})`,
      );
    }

    showSnackbar(data.pinned ? "Proxy pinned" : "Proxy unpinned");
  } catch (error) {
    console.error("Pin error:", error);
    showSnackbar("Network error");
  }
}
function showQRCode(server, port, secret, proxyType = "mtproto") {
  const qrLink =
    proxyType === "web"
      ? `tg://webproxy?server=${server}&secret=${secret}`
      : `tg://proxy?server=${server}&port=${port}&secret=${secret}`;

  // Clear previous QR code
  const container = document.getElementById("qr-code-container");
  container.innerHTML = "";

  // Generate QR code using the library
  const qrcode = new QRCode(container, {
    text: qrLink,
    width: 256,
    height: 256,
    colorDark: getComputedStyle(document.documentElement)
      .getPropertyValue("--md-sys-color-on-surface")
      .trim(),
    colorLight: getComputedStyle(document.documentElement)
      .getPropertyValue("--md-sys-color-surface")
      .trim(),
    correctLevel: QRCode.CorrectLevel.M,
  });

  openDialog("qr-dialog");
}
