/* dsh-redteam site — small progressive enhancements, no dependencies. */
(() => {
  'use strict';

  const root = document.documentElement;
  root.classList.add('js');

  const store = {
    get(key) {
      try { return window.localStorage.getItem(key); } catch { return null; }
    },
    set(key, value) {
      try { window.localStorage.setItem(key, value); } catch { /* private mode */ }
    },
  };

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  /* ---------------------------------------------------------------- theme */
  const THEME_KEY = 'dsh-redteam-theme';
  const lightMedia = window.matchMedia('(prefers-color-scheme: light)');

  function themeColor(theme) {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#ffffff' : '#0a0b0e');
  }

  function swapThemeImages(theme) {
    for (const img of document.querySelectorAll('img[data-src-light][data-src-dark]')) {
      const next = theme === 'dark' ? img.dataset.srcDark : img.dataset.srcLight;
      if (next && img.getAttribute('src') !== next) img.setAttribute('src', next);
    }
  }

  function applyTheme(theme, persist) {
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
    if (persist) store.set(THEME_KEY, theme);
    themeColor(theme);
    for (const btn of document.querySelectorAll('[data-theme-toggle]')) {
      btn.setAttribute('aria-label', theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
      btn.setAttribute('title', theme === 'dark' ? 'Light theme' : 'Dark theme');
    }
    swapThemeImages(theme);
  }

  const savedTheme = store.get(THEME_KEY);
  const initialTheme = savedTheme === 'light' || savedTheme === 'dark'
    ? savedTheme
    : (lightMedia.matches ? 'light' : 'dark');
  applyTheme(initialTheme, false);

  const onSchemeChange = (event) => {
    if (!store.get(THEME_KEY)) applyTheme(event.matches ? 'light' : 'dark', false);
  };
  if (lightMedia.addEventListener) lightMedia.addEventListener('change', onSchemeChange);
  else if (lightMedia.addListener) lightMedia.addListener(onSchemeChange);

  document.addEventListener('click', (event) => {
    const toggle = event.target.closest('[data-theme-toggle]');
    if (!toggle) return;
    event.preventDefault();
    applyTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true);
  });

  /* ---------------------------------------------------------------- header + nav
     The Library group is a <details> disclosure, so it already opens by click,
     Enter/Space and touch without JavaScript. This adds the conventions a
     disclosure does not get for free: Escape and outside-click close it, focus
     leaving the group closes it, and the open mobile menu keeps Tab inside the
     header. */
  const header = document.querySelector('[data-header]');
  const navToggle = document.querySelector('[data-nav-toggle]');
  const nav = document.querySelector('[data-nav]');
  const library = document.querySelector('[data-nav-library]');
  const navOpen = () => !!nav && nav.classList.contains('open');

  function setLibrary(open, returnFocus) {
    if (!library || library.open === open) return;
    library.open = open;
    if (!open && returnFocus) {
      const summary = library.querySelector('summary');
      if (summary) summary.focus();
    }
  }

  function closeNav(returnFocus) {
    if (!nav) return;
    nav.classList.remove('open');
    document.body.classList.remove('nav-open');
    if (navToggle) {
      navToggle.setAttribute('aria-expanded', 'false');
      navToggle.setAttribute('aria-label', 'Open menu');
    }
    if (returnFocus && navToggle) navToggle.focus();
  }

  function openNav() {
    if (!nav) return;
    nav.classList.add('open');
    document.body.classList.add('nav-open');
    if (navToggle) {
      navToggle.setAttribute('aria-expanded', 'true');
      navToggle.setAttribute('aria-label', 'Close menu');
    }
    setLibrary(true, false);
    const first = nav.querySelector('a');
    if (first) first.focus();
  }

  if (navToggle && nav) {
    navToggle.addEventListener('click', () => {
      if (navOpen()) closeNav(false);
      else openNav();
    });
    nav.addEventListener('click', (event) => {
      if (event.target.closest('a')) closeNav(false);
    });
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape' || !navOpen()) return;
      event.preventDefault();
      closeNav(true);
    });
    document.addEventListener('click', (event) => {
      if (!navOpen()) return;
      if (nav.contains(event.target) || navToggle.contains(event.target)) return;
      closeNav(false);
    });
    window.addEventListener('resize', () => {
      if (window.innerWidth > 1180 && navOpen()) {
        closeNav(false);
        setLibrary(false, false);
      }
    }, { passive: true });

    /* While the menu is open the page behind the scrim is inert to the pointer,
       so it is inert to Tab too: cycle within the header controls. */
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Tab' || !navOpen() || !header) return;
      const items = [...header.querySelectorAll('a[href], button:not([disabled])')]
        .filter((node) => node.getClientRects().length > 0);
      if (items.length < 2) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!header.contains(document.activeElement)) {
        event.preventDefault();
        first.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      }
    });
  }

  if (library) {
    library.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape' || !library.open) return;
      event.preventDefault();
      event.stopPropagation();
      setLibrary(false, true);
    });
    document.addEventListener('click', (event) => {
      if (!library.open || library.contains(event.target)) return;
      if (navOpen() && navToggle && navToggle.contains(event.target)) return;
      setLibrary(false, false);
    });
    library.addEventListener('focusout', (event) => {
      if (!library.open || !event.relatedTarget) return;
      if (library.contains(event.relatedTarget)) return;
      setLibrary(false, false);
    });
    for (const link of library.querySelectorAll('a')) {
      link.addEventListener('click', () => setLibrary(false, false));
    }
  }

  /* ---------------------------------------------------------------- copy buttons */
  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch { /* fall through to the selection fallback */ }
    }
    try {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.cssText = 'position:fixed;top:-1000px;left:-1000px';
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      return ok;
    } catch {
      return false;
    }
  }

  for (const label of document.querySelectorAll('[data-copy-label]')) {
    label.setAttribute('aria-live', 'polite');
  }

  document.addEventListener('click', async (event) => {
    const btn = event.target.closest('[data-copy]');
    if (!btn) return;
    const target = document.querySelector(btn.dataset.copy);
    if (!target) return;
    const text = target.innerText.replace(/^[\s$#>]+/gm, '').trim();
    const label = btn.querySelector('[data-copy-label]');
    const original = label ? label.textContent : '';
    const ok = await copyText(text);
    if (!ok || !label) return;
    label.textContent = 'Copied';
    if (btn.__copyTimer) window.clearTimeout(btn.__copyTimer);
    btn.__copyTimer = window.setTimeout(() => { label.textContent = original; }, 1600);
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
        if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = i === last ? 0 : i + 1;
        if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = i === 0 ? last : i - 1;
        if (event.key === 'Home') next = 0;
        if (event.key === 'End') next = last;
        if (next === null) return;
        event.preventDefault();
        select(next, true);
      });
    });

    select(Math.max(0, buttons.findIndex((btn) => btn.getAttribute('aria-selected') === 'true')), false);
  }

  /* ---------------------------------------------------------------- workflow demo
     One state machine drives the seven gates: a selected index (0–6), an autoplay
     preference and four independent suspension inputs (pointer, focus, viewport,
     page visibility). The packet position is measured from the DOM so the same
     code serves the horizontal desktop rail and the vertical mobile rail. */
  const flow = document.querySelector('[data-flow]');
  if (flow) {
    const tabs = [...flow.querySelectorAll('[role="tab"]')];
    const tablist = flow.querySelector('[data-flow-tabs]');
    const panel = flow.querySelector('[role="tabpanel"]');
    const panels = [...flow.querySelectorAll('[data-flow-panel]')];
    const rail = flow.querySelector('[data-flow-rail]');
    const fill = flow.querySelector('[data-flow-fill]');
    const dot = flow.querySelector('[data-flow-dot]');
    const count = flow.querySelector('[data-flow-count]');
    const live = flow.querySelector('[data-flow-live]');
    const prevBtn = flow.querySelector('[data-flow-prev]');
    const nextBtn = flow.querySelector('[data-flow-next]');
    const playBtn = flow.querySelector('[data-flow-play]');
    const playLabel = flow.querySelector('[data-flow-play-label]');
    const playIcon = flow.querySelector('[data-play-icon]');
    const pauseIcon = flow.querySelector('[data-pause-icon]');
    const TICK = 2200;

    const labels = ['Scope', 'Rules of Engagement', 'Phase gate', 'Tool run', 'Approval gate', 'Graph + evidence', 'Report'];
    let index = 0;
    let playing = !reducedMotion.matches;
    let hovered = false;
    let focused = false;
    let visible = !('IntersectionObserver' in window);
    let pageVisible = !document.hidden;
    let timer = 0;
    let orientation = '';

    const pad = (value) => String(value).padStart(2, '0');

    function shouldRun() {
      return playing && !reducedMotion.matches && !hovered && !focused && visible && pageVisible;
    }

    function stopTimer() {
      if (timer) window.clearInterval(timer);
      timer = 0;
    }

    function startTimer() {
      if (timer || !shouldRun()) return;
      timer = window.setInterval(() => {
        index = (index + 1) % tabs.length;
        render(false);
      }, TICK);
    }

    function syncTimer() {
      stopTimer();
      startTimer();
    }

    function restartTimer() {
      stopTimer();
      startTimer();
    }

    function updatePlayButton() {
      if (!playBtn) return;
      const hidden = reducedMotion.matches;
      playBtn.hidden = hidden;
      playBtn.setAttribute('aria-label', playing ? 'Pause walkthrough' : 'Play walkthrough');
      if (playLabel) playLabel.textContent = playing ? 'Pause' : 'Play';
      if (playIcon) playIcon.hidden = playing;
      if (pauseIcon) pauseIcon.hidden = !playing;
    }

    function position() {
      if (!rail || !tabs[index]) return;
      const railRect = rail.getBoundingClientRect();
      const activeRect = tabs[index].getBoundingClientRect();
      if (!railRect.width || !railRect.height) return;
      const horizontal = railRect.width >= railRect.height;

      if (!orientation || horizontal !== (orientation === 'horizontal')) {
        orientation = horizontal ? 'horizontal' : 'vertical';
        dot.style.left = horizontal ? '0' : '50%';
        dot.style.top = horizontal ? '50%' : '0';
        fill.style.transformOrigin = horizontal ? 'left center' : 'center top';
        tablist.setAttribute('aria-orientation', orientation);
      }

      if (horizontal) {
        const x = activeRect.left + activeRect.width / 2 - railRect.left;
        fill.style.transform = `scaleX(${Math.max(0, Math.min(1, x / railRect.width))})`;
        dot.style.transform = `translate3d(${x}px, 0, 0) translate(-50%, -50%)`;
      } else {
        const y = activeRect.top + activeRect.height / 2 - railRect.top;
        fill.style.transform = `scaleY(${Math.max(0, Math.min(1, y / railRect.height))})`;
        dot.style.transform = `translate3d(0, ${y}px, 0) translate(-50%, -50%)`;
      }
    }

    let positionQueued = false;
    function queuePosition() {
      if (positionQueued) return;
      positionQueued = true;
      window.requestAnimationFrame(() => {
        positionQueued = false;
        position();
      });
    }

    function render(announce) {
      tabs.forEach((tab, i) => {
        const active = i === index;
        tab.setAttribute('aria-selected', String(active));
        tab.tabIndex = active ? 0 : -1;
      });
      panels.forEach((node, i) => node.classList.toggle('is-active', i === index));
      panel.setAttribute('aria-labelledby', tabs[index].id);
      count.textContent = `${pad(index + 1)} / 07 · ${labels[index]}`;
      if (announce && live) live.textContent = `Step ${index + 1} of 7: ${labels[index]}`;
      updatePlayButton();
      queuePosition();
    }

    function go(next, focus, announce) {
      /* An explicit choice means the operator is driving: stop the demo and let
         the play control hand it back. Hover/focus pause is only temporary. */
      if (!reducedMotion.matches) playing = false;
      index = ((next % tabs.length) + tabs.length) % tabs.length;
      render(announce);
      if (focus) tabs[index].focus();
      restartTimer();
    }

    tabs.forEach((tab, i) => {
      tab.addEventListener('click', () => go(i, false, true));
    });

    tablist.addEventListener('keydown', (event) => {
      const last = tabs.length - 1;
      /* Arrow keys travel from the tab that has focus, even when a click
         selected a different one without moving focus. */
      const focusedIndex = tabs.indexOf(document.activeElement);
      const base = focusedIndex >= 0 ? focusedIndex : index;
      let next = null;
      if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = base === last ? 0 : base + 1;
      if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = base === 0 ? last : base - 1;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = last;
      if (next === null) return;
      event.preventDefault();
      go(next, true, true);
    });

    if (prevBtn) prevBtn.addEventListener('click', () => go(index - 1, false, true));
    if (nextBtn) nextBtn.addEventListener('click', () => go(index + 1, false, true));

    if (playBtn) {
      playBtn.addEventListener('click', () => {
        if (reducedMotion.matches) return;
        playing = !playing;
        /* An explicit Play overrides the hover/focus pauses: otherwise the
           control would be impossible to use while the pointer or focus is
           still inside the stage. */
        if (playing) {
          hovered = false;
          focused = false;
        }
        updatePlayButton();
        restartTimer();
      });
    }

    flow.addEventListener('pointerenter', (event) => {
      if (event.pointerType && event.pointerType !== 'mouse') return;
      hovered = true;
      syncTimer();
    });
    flow.addEventListener('pointerleave', (event) => {
      if (event.pointerType && event.pointerType !== 'mouse') return;
      hovered = false;
      syncTimer();
    });

    /* Any focus inside the demo pauses it while the user reads or navigates.
       Play explicitly clears that pause (and the hover pause) when started. */
    flow.addEventListener('focusin', () => {
      focused = true;
      syncTimer();
    });
    flow.addEventListener('focusout', (event) => {
      if (event.relatedTarget && flow.contains(event.relatedTarget)) return;
      focused = false;
      syncTimer();
    });

    if ('IntersectionObserver' in window) {
      const observer = new IntersectionObserver((entries) => {
        for (const entry of entries) {
          visible = entry.isIntersecting;
          syncTimer();
        }
      }, { threshold: 0.18 });
      observer.observe(flow);
    }

    document.addEventListener('visibilitychange', () => {
      pageVisible = !document.hidden;
      syncTimer();
    });

    let resizeQueued = false;
    window.addEventListener('resize', () => {
      if (resizeQueued) return;
      resizeQueued = true;
      window.requestAnimationFrame(() => {
        resizeQueued = false;
        position();
      });
    }, { passive: true });

    if ('ResizeObserver' in window) {
      let lastWidth = flow.clientWidth;
      const sizeObserver = new ResizeObserver(() => {
        if (flow.clientWidth === lastWidth) return;
        lastWidth = flow.clientWidth;
        position();
      });
      sizeObserver.observe(flow);
    }

    const onMotionChange = (event) => {
      playing = !event.matches;
      updatePlayButton();
      restartTimer();
      position();
    };
    if (reducedMotion.addEventListener) reducedMotion.addEventListener('change', onMotionChange);
    else if (reducedMotion.addListener) reducedMotion.addListener(onMotionChange);

    render(false);
    syncTimer();
    window.requestAnimationFrame(() => {
      position();
      flow.classList.add('is-live');
    });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(position).catch(() => {});
  }

  /* ---------------------------------------------------------------- reveal */
  const reveals = [...document.querySelectorAll('.reveal')];
  if (reveals.length && 'IntersectionObserver' in window && !reducedMotion.matches) {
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
  if (counters.length && 'IntersectionObserver' in window && !reducedMotion.matches) {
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

  /* ---------------------------------------------------------------- scroll state
     One rAF per frame does the progress bar, the header shadow, the active section
     on the homepage and the docs table of contents, so nothing double-triggers. */
  const progressBar = document.querySelector('[data-progress]');
  const sectionPairs = [...document.querySelectorAll('[data-nav] a[href*="#"]')]
    .map((link) => {
      const url = new URL(link.getAttribute('href'), window.location.href);
      if (url.pathname !== window.location.pathname || url.hash.length < 2) return null;
      return { link, section: document.getElementById(decodeURIComponent(url.hash.slice(1))) };
    })
    .filter((pair) => pair && pair.section);
  const docNavLinks = [...document.querySelectorAll('.doc-nav a[href^="#"]')]
    .map((link) => ({ link, section: document.getElementById(link.getAttribute('href').slice(1)) }))
    .filter((pair) => pair.section);

  /* Long-form reading: the article/guide TOC follows the section in view and the
     fixed progress hairline tracks the whole document. One implementation for
     both articles and guides, driven by the shared paintScroll pass. */
  const articleBar = document.querySelector('[data-article-progress]');
  const tocPairs = [...document.querySelectorAll('.article-toc a[href^="#"]')]
    .map((link) => ({ link, section: document.getElementById(link.getAttribute('href').slice(1)) }))
    .filter((pair) => pair.section);

  /* On phones the article table of contents is a horizontal chip rail; keep the
     current section's chip in view as the reader scrolls the article. */
  const tocScroller = document.querySelector('.article-toc ol');
  let tocCurrent = null;

  function keepTocVisible() {
    if (!tocScroller || tocScroller.scrollWidth <= tocScroller.clientWidth + 1) return;
    const active = tocScroller.querySelector('a[aria-current="true"]');
    if (!active || active === tocCurrent) return;
    tocCurrent = active;
    const chip = active.getBoundingClientRect();
    const rail = tocScroller.getBoundingClientRect();
    if (chip.left < rail.left + 6 || chip.right > rail.right - 6) {
      tocScroller.scrollLeft += chip.left - rail.left - 10;
    }
  }

  let currentNav = null;
  let currentDoc = null;
  let currentToc = null;

  function paintScroll() {
    const y = window.scrollY;
    const max = document.documentElement.scrollHeight - window.innerHeight;

    if (progressBar) {
      const ratio = max > 0 ? Math.min(1, Math.max(0, y / max)) : 0;
      progressBar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    }

    if (header) header.classList.toggle('is-scrolled', y > 6);

    if (sectionPairs.length) {
      const probe = y + (header ? header.offsetHeight : 66) + 100;
      let current = null;
      for (const pair of sectionPairs) {
        if (pair.section.getBoundingClientRect().top + y <= probe) current = pair;
      }
      const link = current ? current.link : null;
      if (link !== currentNav) {
        if (currentNav) currentNav.removeAttribute('aria-current');
        currentNav = link;
        if (currentNav) currentNav.setAttribute('aria-current', 'location');
      }
    }

    if (docNavLinks.length) {
      const probe = y + (header ? header.offsetHeight : 66) + 80;
      let current = null;
      for (const pair of docNavLinks) {
        if (pair.section.getBoundingClientRect().top + y <= probe) current = pair;
      }
      const link = current ? current.link : null;
      if (link !== currentDoc) {
        if (currentDoc) currentDoc.removeAttribute('aria-current');
        currentDoc = link;
        if (currentDoc) currentDoc.setAttribute('aria-current', 'location');
      }
    }

    if (tocPairs.length) {
      const probe = y + (header ? header.offsetHeight : 66) + 96;
      let current = null;
      for (const pair of tocPairs) {
        if (pair.section.getBoundingClientRect().top + y <= probe) current = pair;
      }
      const link = current ? current.link : null;
      if (link !== currentToc) {
        if (currentToc) currentToc.removeAttribute('aria-current');
        currentToc = link;
        if (currentToc) currentToc.setAttribute('aria-current', 'true');
      }
    }

    if (articleBar) {
      const ratio = max > 0 ? Math.min(1, Math.max(0, y / max)) : 0;
      articleBar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    }

    keepTocVisible();
  }

  let scrollQueued = false;
  function queueScrollPaint() {
    if (scrollQueued) return;
    scrollQueued = true;
    window.requestAnimationFrame(() => {
      scrollQueued = false;
      paintScroll();
    });
  }
  window.addEventListener('scroll', queueScrollPaint, { passive: true });
  window.addEventListener('resize', queueScrollPaint);
  paintScroll();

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

    if (countLine) countLine.setAttribute('aria-live', 'polite');
    if (empty) empty.setAttribute('role', 'status');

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

    if (search) {
      search.addEventListener('input', apply);
      search.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && search.value) {
          search.value = '';
          apply();
        }
      });
    }
    for (const chip of chips) {
      chip.addEventListener('click', () => {
        activeGroup = chip.dataset.resGroup;
        for (const other of chips) other.setAttribute('aria-pressed', String(other === chip));
        apply();
      });
    }
    apply();
  }

  /* ---------------------------------------------------------------- 404 path */
  const requestedPath = document.querySelector('[data-requested-path]');
  if (requestedPath) {
    const value = `${window.location.pathname}${window.location.hash}`;
    requestedPath.textContent = value.length > 90 ? `${value.slice(0, 88)}…` : value;
  }

  /* ---------------------------------------------------------------- scroll regions
     Tables, figures and code blocks scroll inside their frame on phones. A
     scrollable box is focusable so a keyboard user can pan it with the arrows;
     the attribute is only added while it actually overflows. */
  const scrollRegions = [...document.querySelectorAll('pre, .table-wrap, .prose figure, .verify-snippet, .doc-nav, .chips, .article-toc ol')];

  const fadeRails = [...document.querySelectorAll('.doc-nav, .chips, .article-toc ol')];

  function paintScrollEdge(node) {
    const max = node.scrollWidth - node.clientWidth;
    if (max > 1) {
      node.toggleAttribute('data-scroll-left', node.scrollLeft > 2);
      node.toggleAttribute('data-scroll-right', node.scrollLeft < max - 2);
    } else {
      node.removeAttribute('data-scroll-left');
      node.removeAttribute('data-scroll-right');
    }
  }

  for (const node of fadeRails) {
    node.addEventListener('scroll', () => paintScrollEdge(node), { passive: true });
  }

  function markScrollRegions() {
    for (const node of scrollRegions) {
      const overflows = node.scrollWidth > node.clientWidth + 1;
      if (overflows && !node.hasAttribute('tabindex')) {
        node.setAttribute('tabindex', '0');
        node.dataset.scrollRegion = '';
      } else if (!overflows && node.dataset.scrollRegion !== undefined) {
        node.removeAttribute('tabindex');
        delete node.dataset.scrollRegion;
      }
    }
    for (const node of fadeRails) paintScrollEdge(node);
  }

  markScrollRegions();
  window.addEventListener('load', markScrollRegions);
  let regionQueued = false;
  window.addEventListener('resize', () => {
    if (regionQueued) return;
    regionQueued = true;
    window.requestAnimationFrame(() => {
      regionQueued = false;
      markScrollRegions();
    });
  }, { passive: true });

  /* ---------------------------------------------------------------- article filters */
  const insightRoot = document.querySelector('[data-insights]');
  const insightChips = [...document.querySelectorAll('[data-insight-filters] [data-cat]')];
  if (insightRoot && insightChips.length) {
    const cards = [...insightRoot.querySelectorAll('[data-cat]')];
    const count = document.querySelector('[data-insight-count]');
    let activeCat = 'all';

    function applyInsightFilter() {
      let visible = 0;
      for (const card of cards) {
        const show = activeCat === 'all' || card.dataset.cat === activeCat;
        card.hidden = !show;
        if (show) visible += 1;
      }
      for (const chip of insightChips) chip.setAttribute('aria-pressed', String(chip.dataset.cat === activeCat));
      if (count) count.textContent = `${visible} ${visible === 1 ? 'article' : 'articles'}`;
    }

    for (const chip of insightChips) {
      chip.addEventListener('click', () => {
        activeCat = chip.dataset.cat;
        applyInsightFilter();
      });
    }
    applyInsightFilter();
  }

  /* ---------------------------------------------------------------- footer year */
  const year = document.querySelector('[data-year]');
  if (year) year.textContent = String(new Date().getFullYear());
})();
