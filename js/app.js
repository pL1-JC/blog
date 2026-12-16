/**
 * pL1 // Security Researcher, Minimal Router & View Renderer
 * Works directly via file:// as well as static HTTP hosts.
 */
(function () {
  "use strict";

  const DATA = {
    profile: window.PL1_PROFILE || (window.PL1_DATA && window.PL1_DATA.profile) || {},
    posts: (
      Array.isArray(window.PL1_POSTS)
        ? window.PL1_POSTS.slice()
        : ((window.PL1_DATA && window.PL1_DATA.posts) || []).slice()
    ).sort((a, b) => (b.date || "").localeCompare(a.date || ""))
  };

  const state = {
    categoryFilter: "ALL"
  };

  // --------------------------------------------------------------------------
  // Utilities
  // --------------------------------------------------------------------------

  function safeExternalUrl(url) {
    try {
      const parsed = new URL(String(url));
      return parsed.protocol === "https:" ? parsed.href : "#/";
    } catch (_) {
      return "#/";
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatProse(text) {
    let out = escapeHtml(text);
    out = out.replace(/`([^`]+)`/g, "<code>$1</code>");
    out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    return out;
  }

  function highlightCode(code, language) {
    const lang = (language || "").toLowerCase();
    const escaped = escapeHtml(code);

    const kwMap = {
      python: /\b(import|from|def|return|for|in|if|else|and|or|not|as|with|class|True|False|None)\b/g,
      yara: /\b(rule|meta|strings|condition|and|or|not|of|them|wide|ascii|nocase|uint16|filesize|MB)\b/g,
      yaml: /^(\s*[a-zA-Z0-9_-]+)(?=:)/gm,
      kql: /\b(let|where|extend|summarize|sort|by|desc|asc|in|has_any|dynamic|ago|count|make_set|dcount|bin|parse_json|tostring|coalesce|project|join|kind|round|todouble|max_of|or|and)\b/gi,
      json: /(&quot;[^&]*?&quot;)(?=\s*:)/g
    };

    const slots = [];
    const stash = (html) => {
      const idx = slots.length;
      slots.push(html);
      return `\u0000TOK${idx}\u0000`;
    };

    let work = escaped;

    if (lang === "python" || lang === "yaml") {
      work = work.replace(/(^|\s)(#[^\n]*)/gm, (_, pre, cmt) => pre + stash(`<span class="tok-cmt">${cmt}</span>`));
    } else if (lang === "yara" || lang === "kql") {
      work = work.replace(/(\/\/[^\n]*)/g, (cmt) => stash(`<span class="tok-cmt">${cmt}</span>`));
    }

    if (lang !== "json") {
      work = work.replace(/(&quot;[^&\n]*?&quot;|&#39;[^&\n]*?&#39;)/g, (s) =>
        stash(`<span class="tok-str">${s}</span>`)
      );
    } else {
      work = work.replace(/(&quot;[^&\n]*?&quot;)(\s*:)/g, (_, key, colon) =>
        stash(`<span class="tok-key">${key}</span>`) + colon
      );
      work = work.replace(/(&quot;[^&\n]*?&quot;)/g, (s) =>
        stash(`<span class="tok-str">${s}</span>`)
      );
    }

    const kwRegex = kwMap[lang];
    if (kwRegex) {
      if (lang === "yaml") {
        work = work.replace(kwRegex, (_, k) => `<span class="tok-key">${k}</span>`);
      } else if (lang !== "json") {
        work = work.replace(kwRegex, (kw) => `<span class="tok-kw">${kw}</span>`);
      }
    }

    work = work.replace(/\b(0x[0-9a-fA-F]+|\d+(?:\.\d+)?d?)\b/g, '<span class="tok-num">$1</span>');
    work = work.replace(/\u0000TOK(\d+)\u0000/g, (_, idx) => slots[Number(idx)]);
    return work;
  }

  function renderCodeBlock(code, language, title) {
    const id = "code-" + Math.random().toString(36).slice(2, 9);
    return `
      <div class="code-block">
        <div class="code-header">
          <div>
            <span class="code-lang">${escapeHtml(language || "text")}</span>
            <span class="code-title">${escapeHtml(title || "snippet")}</span>
          </div>
          <button type="button" class="copy-btn" data-copy-target="${id}">Copy</button>
        </div>
        <pre><code id="${id}">${highlightCode(code, language)}</code></pre>
      </div>
    `;
  }

  function badgeClassForCategory(cat) {
    const upper = (cat || "").toUpperCase();
    if (upper.includes("INSIDER")) return "badge-insider";
    if (upper.includes("HUNT")) return "badge-hunt";
    if (upper.includes("DETECTION")) return "badge-det";
    if (upper.includes("WRITE")) return "badge-writeup";
    if (upper.includes("RANDOM")) return "badge-random";
    return "badge-re";
  }

  function getPostCategories(post) {
    const raw = post.categories !== undefined ? post.categories : post.category;
    if (Array.isArray(raw)) {
      return raw.map((c) => String(c || "").trim()).filter(Boolean);
    }
    if (typeof raw === "string" && raw.trim()) {
      return [raw.trim()];
    }
    return [];
  }

  function renderCategoryBadges(post) {
    return getPostCategories(post)
      .map((cat) => `<span class="badge ${badgeClassForCategory(cat)}">${escapeHtml(cat)}</span>`)
      .join("");
  }

  // --------------------------------------------------------------------------
  // View Renderers
  // --------------------------------------------------------------------------

  function renderHomeView() {
    const p = DATA.profile;
    const categories = ["ALL", "INSIDER THREAT", "DETECTIONS", "THREAT HUNTING", "WRITE-UP", "RANDOM"];
    const posts = DATA.posts.filter(
      (post) =>
        state.categoryFilter === "ALL" ||
        getPostCategories(post).some((cat) => cat.toUpperCase() === state.categoryFilter)
    );

    const cardsHtml = posts.length
      ? posts
          .map(
            (post) => `
              <article class="post-item">
                <div class="post-meta-row">
                  <div class="card-badges">
                    ${renderCategoryBadges(post)}
                  </div>
                  <span class="card-date">${escapeHtml(post.date)} &bull; ${escapeHtml(post.readTime)}</span>
                </div>
                <h3 class="card-title">
                  <a href="#/post/${encodeURIComponent(post.slug)}">${escapeHtml(post.title)}</a>
                </h3>
                <p class="card-summary">${formatProse(post.summary)}</p>
              </article>
            `
          )
          .join("")
      : `
        <div class="empty-state">
          <p>No posts in this category.</p>
        </div>
      `;

    const asciiBanner = [
      "      ███        ████",
      "      ███      ▄█████",
      "████▄ ███         ███",
      "██ ██ ███         ███",
      "████▀ ████████    ███",
      "██ ▒░ ▓▒░▓▒▒░▓    ▒▓░",
      "▀▀ ░   ░  ░  ░    ░  ",
      "░                    "
    ].join("\n");

    return `
      <div class="container">
        <section class="hero-minimal" aria-label="Introduction">
          <div class="banner-scroll">
            <div class="ascii" role="img" aria-label="pL1">${escapeHtml(asciiBanner)}</div>
          </div>
          <p class="hero-subtitle">
            ${escapeHtml(p.headline)}
          </p>
        </section>

        <div class="list-header">
          <h2 class="section-title"><span class="slash">//</span> Dispatches</h2>
          <div class="filter-pills" role="group" aria-label="Filter posts by category">
            ${categories
              .map(
                (cat) => `
                  <button
                    type="button"
                    class="pill-btn ${state.categoryFilter === cat ? "is-active" : ""}"
                    data-filter-cat="${escapeHtml(cat)}"
                  >${escapeHtml(cat)}</button>
                `
              )
              .join("")}
          </div>
        </div>

        <div class="post-list">
          ${cardsHtml}
        </div>
      </div>
    `;
  }

  function renderBlock(block) {
    if (block.type === "p") {
      return `<p>${formatProse(block.text)}</p>`;
    }
    if (block.type === "callout") {
      const allowedVariants = ["note", "warning", "tip"];
      const variant = allowedVariants.includes(block.variant) ? block.variant : "note";
      const bodyHtml = Array.isArray(block.items) && block.items.length
        ? `<ul>${block.items.map((item) => `<li>${formatProse(item)}</li>`).join("")}</ul>`
        : `<p>${formatProse(block.text || "")}</p>`;
      return `
        <div class="callout callout-${variant}">
          <span class="callout-label">${escapeHtml(block.label || "NOTE")}</span>
          ${bodyHtml}
        </div>
      `;
    }
    if (block.type === "table") {
      const headers = (block.headers || []).map((h) => `<th>${escapeHtml(h)}</th>`).join("");
      const rows = (block.rows || [])
        .map((row) => `<tr>${row.map((cell) => `<td>${formatProse(cell)}</td>`).join("")}</tr>`)
        .join("");
      return `
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr>${headers}</tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      `;
    }
    if (block.type === "code") {
      return renderCodeBlock(block.code, block.language, block.title);
    }
    return "";
  }

  function renderPostView(slug) {
    const idx = DATA.posts.findIndex((p) => p.slug === slug);
    if (idx === -1) {
      return `
        <div class="container">
          <a href="#/" class="article-back">&larr; Back to Posts</a>
          <div class="empty-state">
            <p>Post <code>${escapeHtml(slug)}</code> not found.</p>
          </div>
        </div>
      `;
    }

    const post = DATA.posts[idx];
    const prevPost = idx > 0 ? DATA.posts[idx - 1] : null;
    const nextPost = idx < DATA.posts.length - 1 ? DATA.posts[idx + 1] : null;

    const mitreHtml = (post.mitre || [])
      .map((m) => `<span class="badge badge-mitre">${escapeHtml(m)}</span>`)
      .join("");

    const sectionsHtml = (post.sections || [])
      .map(
        (sec) => `
          <section class="article-section" id="${escapeHtml(sec.id)}">
            <h2>${escapeHtml(sec.heading)}</h2>
            ${(sec.blocks || []).map(renderBlock).join("")}
          </section>
        `
      )
      .join("");

    return `
      <div class="container">
        <a href="#/" class="article-back">&larr; Back to Posts</a>

        <article>
          <header class="article-header">
            <div class="card-badges">
              ${renderCategoryBadges(post)}
              ${mitreHtml}
            </div>
            <h1 class="article-title">${escapeHtml(post.title)}</h1>
            <p class="article-subtitle">${formatProse(post.subtitle)}</p>
            <div class="article-meta-line">
              By ${escapeHtml(DATA.profile.handle)} &bull; ${escapeHtml(post.date)} &bull; ${escapeHtml(post.readTime)}
            </div>
          </header>

          <div class="article-body">
            ${sectionsHtml}

            <nav class="post-nav" aria-label="Adjacent Posts">
              <div>
                ${
                  prevPost
                    ? `<a class="post-nav-card" href="#/post/${encodeURIComponent(prevPost.slug)}">
                         <span class="post-nav-dir">&larr; NEWER</span>
                         <span class="post-nav-title">${escapeHtml(prevPost.title)}</span>
                       </a>`
                    : ""
                }
              </div>
              <div>
                ${
                  nextPost
                    ? `<a class="post-nav-card" href="#/post/${encodeURIComponent(nextPost.slug)}">
                         <span class="post-nav-dir">OLDER &rarr;</span>
                         <span class="post-nav-title">${escapeHtml(nextPost.title)}</span>
                       </a>`
                    : ""
                }
              </div>
            </nav>
          </div>
        </article>
      </div>
    `;
  }

  function renderAboutView() {
    const p = DATA.profile;
    const introHtml = (p.aboutIntro || []).map((para) => `<p>${formatProse(para)}</p>`).join("");

    return `
      <div class="container">
        <div class="list-header">
          <h2 class="section-title"><span class="slash">//</span> About ${escapeHtml(p.handle)}</h2>
        </div>

        <section class="about-card">
          ${introHtml}
          <a
            href="${escapeHtml(safeExternalUrl(p.linkedin))}"
            target="_blank"
            rel="noopener noreferrer"
            class="btn"
          >LinkedIn &#8599;</a>
        </section>
      </div>
    `;
  }

  // --------------------------------------------------------------------------
  // Router & Event Wiring
  // --------------------------------------------------------------------------

  function parseRoute() {
    const hash = window.location.hash || "#/";
    if (hash.startsWith("#/post/")) {
      try {
        return { name: "post", slug: decodeURIComponent(hash.slice(7)) };
      } catch (_) {
        return { name: "home" };
      }
    }
    if (hash === "#/about") return { name: "about" };
    return { name: "home" };
  }

  function updateActiveNav(routeName) {
    const target = routeName === "post" ? "home" : routeName;
    document.querySelectorAll(".nav-link[data-route]").forEach((link) => {
      link.classList.toggle("is-active", link.dataset.route === target);
    });
  }

  function updateReadingProgress() {
    const bar = document.getElementById("reading-progress");
    if (!bar) return;
    const route = parseRoute();
    if (route.name !== "post") {
      bar.style.width = "0%";
      return;
    }
    const doc = document.documentElement;
    const maxScroll = doc.scrollHeight - window.innerHeight;
    const pct = maxScroll > 0 ? Math.min(100, Math.max(0, (window.scrollY / maxScroll) * 100)) : 0;
    bar.style.width = pct.toFixed(1) + "%";
  }

  function fallbackCopy(text, onSuccess) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      onSuccess();
    } catch (_) {
      // Ignore if clipboard blocked
    }
    document.body.removeChild(ta);
  }

  function bindCopyButtons(root) {
    root.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.dataset.copyTarget);
        if (!target) return;
        const text = target.textContent || "";
        const markCopied = () => {
          btn.textContent = "Copied!";
          btn.classList.add("is-copied");
          setTimeout(() => {
            btn.textContent = "Copy";
            btn.classList.remove("is-copied");
          }, 1600);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(markCopied).catch(() => fallbackCopy(text, markCopied));
        } else {
          fallbackCopy(text, markCopied);
        }
      });
    });
  }

  function render() {
    const app = document.getElementById("app");
    if (!app) return;

    const route = parseRoute();
    updateActiveNav(route.name);

    if (route.name === "post") {
      app.innerHTML = renderPostView(route.slug);
    } else if (route.name === "about") {
      app.innerHTML = renderAboutView();
    } else {
      app.innerHTML = renderHomeView();
    }

    bindCopyButtons(app);

    app.querySelectorAll("[data-filter-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.categoryFilter = btn.dataset.filterCat;
        render();
      });
    });

    updateReadingProgress();
  }

  document.addEventListener("DOMContentLoaded", () => {
    window.addEventListener("hashchange", () => {
      window.scrollTo({ top: 0, behavior: "instant" });
      render();
    });
    window.addEventListener("scroll", updateReadingProgress, { passive: true });
    render();
  });
})();
