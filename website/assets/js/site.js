/* dsh-redteam site — small progressive enhancements, no dependencies. */
(() => {
  'use strict';

  const root = document.documentElement;
  const store = {
    get(key) {
      try { return window.localStorage.getItem(key); } catch { return null; }
    },
    set(key, value) {
      try { window.localStorage.setItem(key, value); } catch { /* private mode */ }
    },
  };

  /* ---------------------------------------------------------------- theme */
  const THEME_KEY = 'dsh-redteam-theme';
  const media = window.matchMedia('(prefers-color-scheme: light)');

  function applyTheme(theme, persist) {
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
    if (persist) store.set(THEME_KEY, theme);
    for (const btn of document.querySelectorAll('[data-theme-toggle]')) {
      btn.setAttribute('aria-label', theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
      btn.setAttribute('title', theme === 'dark' ? 'Light theme' : 'Dark theme');
    }
    swapThemeImages(theme);
  }

  function swapThemeImages(theme) {
    for (const img of document.querySelectorAll('img[data-src-light][data-src-dark]')) {
      const next = theme === 'dark' ? img.dataset.srcDark : img.dataset.srcLight;
      if (next && img.getAttribute('src') !== next) img.setAttribute('src', next);
    }
  }

  const savedTheme = store.get(THEME_KEY);
  const initialTheme = savedTheme || (media.matches ? 'light' : 'dark');
  applyTheme(initialTheme, false);

  media.addEventListener('change', (event) => {
    if (!store.get(THEME_KEY)) applyTheme(event.matches ? 'light' : 'dark', false);
  });

  document.addEventListener('click', (event) => {
    const toggle = event.target.closest('[data-theme-toggle]');
    if (!toggle) return;
    event.preventDefault();
    applyTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true);
  });

  /* ---------------------------------------------------------------- nav */
  const navToggle = document.querySelector('[data-nav-toggle]');
  const nav = document.querySelector('[data-nav]');
  if (navToggle && nav) {
    navToggle.addEventListener('click', () => {
      const open = nav.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', String(open));
    });
    nav.addEventListener('click', (event) => {
      if (event.target.closest('a')) {
        nav.classList.remove('open');
        navToggle.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && nav.classList.contains('open')) {
        nav.classList.remove('open');
        navToggle.setAttribute('aria-expanded', 'false');
        navToggle.focus();
      }
    });
  }

  /* ---------------------------------------------------------------- copy buttons */
  document.addEventListener('click', async (event) => {
    const btn = event.target.closest('[data-copy]');
    if (!btn) return;
    const target = document.querySelector(btn.dataset.copy);
    if (!target) return;
    const text = target.innerText.replace(/^[\s$#>]+/gm, '').trim();
    try {
      await navigator.clipboard.writeText(text);
      const label = btn.querySelector('[data-copy-label]');
      if (label) {
        const original = label.textContent;
        label.textContent = 'Copied';
        setTimeout(() => { label.textContent = original; }, 1600);
      }
    } catch {
      /* clipboard unavailable; leave the command selectable */
    }
  });

  /* ---------------------------------------------------------------- tabs */
  for (const tabs of document.querySelectorAll('[data-tabs]')) {
    const buttons = [...tabs.querySelectorAll('[role="tab"]')];
    const panels = buttons.map((btn) => document.getElementById(btn.getAttribute('aria-controls')));

    function select(index, focus) {
      buttons.forEach((btn, i) => {
        const active = i === index;
        btn.setAttribute('aria-selected', String(active));
        btn.tabIndex = active ? 0 : -1;
        if (panels[i]) panels[i].hidden = !active;
      });
      if (focus) buttons[index].focus();
    }

    buttons.forEach((btn, i) => {
      btn.addEventListener('click', () => select(i, false));
      btn.addEventListener('keydown', (event) => {
        const last = buttons.length - 1;
        let next = null;
        if (event.key === 'ArrowRight') next = i === last ? 0 : i + 1;
        if (event.key === 'ArrowLeft') next = i === 0 ? last : i - 1;
        if (event.key === 'Home') next = 0;
        if (event.key === 'End') next = last;
        if (next === null) return;
        event.preventDefault();
        select(next, true);
      });
    });

    select(Math.max(0, buttons.findIndex((btn) => btn.getAttribute('aria-selected') === 'true')), false);
  }

  /* ---------------------------------------------------------------- reveal */
  const reveals = [...document.querySelectorAll('.reveal')];
  if (reveals.length && 'IntersectionObserver' in window && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('in');
        observer.unobserve(entry.target);
      }
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });
    for (const node of reveals) observer.observe(node);
  } else {
    for (const node of reveals) node.classList.add('in');
  }

  /* ---------------------------------------------------------------- counters
     The final number is already in the DOM; this only animates towards it,
     once, and only when motion is welcome. */
  const counters = [...document.querySelectorAll('[data-count]')];
  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)');

  if (counters.length && 'IntersectionObserver' in window && !prefersReduced.matches) {
    const countUp = (node) => {
      const target = Number.parseInt(node.dataset.count, 10);
      if (!Number.isFinite(target)) return;
      const duration = 700;
      const start = performance.now();
      node.textContent = '0';
      const step = (now) => {
        const progress = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        node.textContent = String(Math.round(target * eased));
        if (progress < 1) window.requestAnimationFrame(step);
        else node.textContent = String(target);
      };
      window.requestAnimationFrame(step);
    };

    const counterObserver = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        countUp(entry.target);
        counterObserver.unobserve(entry.target);
      }
    }, { threshold: 0.6 });

    for (const node of counters) counterObserver.observe(node);
  }

  /* ---------------------------------------------------------------- scroll progress */
  const progressBar = document.querySelector('[data-progress]');
  if (progressBar) {
    let queued = false;
    const paint = () => {
      queued = false;
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      progressBar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    };
    const queue = () => {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(paint);
    };
    window.addEventListener('scroll', queue, { passive: true });
    window.addEventListener('resize', queue);
    paint();
  }

  /* ---------------------------------------------------------------- active section */
  const sectionPairs = [...document.querySelectorAll('[data-nav] a[href^="#"]')]
    .map((link) => ({ link, section: document.getElementById(link.getAttribute('href').slice(1)) }))
    .filter((pair) => pair.section);

  if (sectionPairs.length && 'IntersectionObserver' in window) {
    const visible = new Set();
    let current = null;

    const updateCurrent = () => {
      const first = sectionPairs.find((pair) => visible.has(pair.section)) || null;
      const next = first ? first.link : null;
      if (next === current) return;
      if (current) current.removeAttribute('aria-current');
      current = next;
      if (current) current.setAttribute('aria-current', 'location');
    };

    const navObserver = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target);
        else visible.delete(entry.target);
      }
      updateCurrent();
    }, { rootMargin: '-25% 0px -65% 0px', threshold: 0 });

    for (const pair of sectionPairs) navObserver.observe(pair.section);
    updateCurrent();
  }

  /* ---------------------------------------------------------------- resource filters */
  const filterRoot = document.querySelector('[data-resources]');
  if (filterRoot) {
    const search = filterRoot.querySelector('[data-res-search]');
    const chips = [...filterRoot.querySelectorAll('[data-res-group]')];
    const rows = () => [...filterRoot.querySelectorAll('[data-res-row]')];
    const groups = [...filterRoot.querySelectorAll('[data-res-group-block]')];
    const countLine = filterRoot.querySelector('[data-res-count]');
    const empty = filterRoot.querySelector('[data-res-empty]');
    let activeGroup = 'all';

    const normalize = (value) => String(value || '').toLowerCase();

    function apply() {
      const query = normalize(search ? search.value : '').trim();
      let visible = 0;
      for (const row of rows()) {
        const haystack = normalize(row.dataset.search || row.textContent);
        const groupOk = activeGroup === 'all' || row.dataset.group === activeGroup;
        const queryOk = !query || haystack.includes(query);
        const show = groupOk && queryOk;
        row.hidden = !show;
        if (show) visible += 1;
      }
      for (const block of groups) {
        const any = [...block.querySelectorAll('[data-res-row]')].some((row) => !row.hidden);
        block.hidden = !any;
      }
      if (countLine) countLine.textContent = `${visible} ${visible === 1 ? 'resource' : 'resources'}`;
      if (empty) empty.style.display = visible === 0 ? 'block' : 'none';
    }

    if (search) search.addEventListener('input', apply);
    for (const chip of chips) {
      chip.addEventListener('click', () => {
        activeGroup = chip.dataset.resGroup;
        for (const other of chips) other.setAttribute('aria-pressed', String(other === chip));
        apply();
      });
    }
    apply();
  }

  /* ---------------------------------------------------------------- footer year */
  const year = document.querySelector('[data-year]');
  if (year) year.textContent = String(new Date().getFullYear());
})();
