// graph.js — a small force-directed graph renderer on <canvas>, built
// from scratch so the app has zero runtime dependency on a CDN (some
// browsers' tracking prevention blocks third-party script CDNs outright,
// which is exactly the kind of "works on my machine" failure this avoids).
//
// Usage:
//   const graph = new ForceGraph(containerEl, { onNodeClick });
//   graph.setData(nodes, edges);
//   graph.pulse([{id, delayMs, color, sizeBoost}, ...]);
//   graph.focus(nodeId);

class ForceGraph {
  constructor(container, { onNodeClick } = {}) {
    this.container = container;
    this.onNodeClick = onNodeClick;
    this.canvas = document.createElement('canvas');
    this.canvas.setAttribute('role', 'img');
    container.appendChild(this.canvas);
    this.ctx = this.canvas.getContext('2d');

    this.nodes = new Map();  // id -> {id, x, y, vx, vy, r, color, borderColor}
    this.edges = [];          // {source, target}

    this.transform = { x: 0, y: 0, scale: 1 };
    this.dragging = null;      // node being dragged
    this.panStart = null;
    this.hoveredNode = null;
    this.simTicksLeft = 0;
    this.rafId = null;

    this._resizeObserver = new ResizeObserver(() => this._resize());
    this._resizeObserver.observe(container);
    this._resize();

    this._bindEvents();
  }

  _resize() {
    const rect = this.container.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    this.width = rect.width;
    this.height = rect.height;
    this.canvas.width = rect.width * dpr;
    this.canvas.height = rect.height * dpr;
    this.canvas.style.width = rect.width + 'px';
    this.canvas.style.height = rect.height + 'px';
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this._draw();
  }

  setData(nodeList, edgeList) {
    const prev = this.nodes;
    this.nodes = new Map();
    const cx = this.width / 2, cy = this.height / 2;
    const R = Math.min(this.width, this.height) * 0.38;

    nodeList.forEach((n, i) => {
      const old = prev.get(n.id);
      const angle = (i / nodeList.length) * Math.PI * 2;
      this.nodes.set(n.id, {
        id: n.id,
        x: old ? old.x : cx + Math.cos(angle) * R + (Math.random() - 0.5) * 20,
        y: old ? old.y : cy + Math.sin(angle) * R + (Math.random() - 0.5) * 20,
        vx: 0, vy: 0,
        r: n.r || 7,
        baseR: n.r || 7,
        color: n.color,
        baseColor: n.color,
        border: n.border,
        baseBorder: n.border,
        label: n.label ?? n.id,
      });
    });

    this.edges = edgeList
      .filter((e) => this.nodes.has(e.source) && this.nodes.has(e.target))
      .map((e) => ({ ...e }));

    this.simTicksLeft = 260; // settle, then freeze — saves CPU once stable
    this._loop();
  }

  focus(nodeId, scale = 1.6) {
    const n = this.nodes.get(nodeId);
    if (!n) return;
    const target = {
      x: this.width / 2 - n.x * scale,
      y: this.height / 2 - n.y * scale,
      scale,
    };
    this._animateTransform(target, 380);
    this._pulseSelect(nodeId);
  }

  // Lights up a sequence of nodes with staggered delays — the propagation
  // pulse used for blast-radius results and path-finder chains.
  pulse(sequence) {
    sequence.forEach(({ id, delayMs = 0, color = '#F2A93B', sizeBoost = 4 }) => {
      setTimeout(() => {
        const n = this.nodes.get(id);
        if (!n) return;
        n.color = color;
        n.border = color;
        n.r = n.baseR + sizeBoost;
        this._draw();
        this._kick();
        setTimeout(() => {
          n.color = n.baseColor;
          n.border = n.baseBorder;
          n.r = n.baseR;
          this._draw();
        }, 900);
      }, window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : delayMs);
    });
  }

  _pulseSelect(nodeId) {
    const n = this.nodes.get(nodeId);
    if (!n) return;
    n.r = n.baseR + 5;
    this._draw();
    setTimeout(() => { n.r = n.baseR; this._draw(); }, 700);
  }

  _animateTransform(target, duration) {
    const start = { ...this.transform };
    const t0 = performance.now();
    const step = (now) => {
      const p = Math.min(1, (now - t0) / duration);
      const ease = 1 - Math.pow(1 - p, 3);
      this.transform.x = start.x + (target.x - start.x) * ease;
      this.transform.y = start.y + (target.y - start.y) * ease;
      this.transform.scale = start.scale + (target.scale - start.scale) * ease;
      this._draw();
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  _kick() {
    if (this.simTicksLeft < 20) this.simTicksLeft = 20;
    this._loop();
  }

  // --- physics -------------------------------------------------------
  _tick() {
    const nodes = [...this.nodes.values()];
    const REPEL = 3600;
    const SPRING = 0.018;
    const SPRING_LEN = 95;
    const CENTER = 0.0012;
    const DAMPING = 0.82;
    const cx = this.width / 2, cy = this.height / 2;

    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      if (a === this.dragging) continue;
      let fx = (cx - a.x) * CENTER;
      let fy = (cy - a.y) * CENTER;
      for (let j = 0; j < nodes.length; j++) {
        if (i === j) continue;
        const b = nodes[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let distSq = dx * dx + dy * dy || 0.01;
        if (distSq < 90000) {
          const dist = Math.sqrt(distSq);
          const force = REPEL / distSq;
          fx += (dx / dist) * force;
          fy += (dy / dist) * force;
        }
      }
      a.vx = (a.vx + fx) * DAMPING;
      a.vy = (a.vy + fy) * DAMPING;
    }

    this.edges.forEach((e) => {
      const a = this.nodes.get(e.source), b = this.nodes.get(e.target);
      if (!a || !b) return;
      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const diff = (dist - SPRING_LEN) * SPRING;
      const fx = (dx / dist) * diff, fy = (dy / dist) * diff;
      if (a !== this.dragging) { a.vx += fx; a.vy += fy; }
      if (b !== this.dragging) { b.vx -= fx; b.vy -= fy; }
    });

    nodes.forEach((n) => {
      if (n === this.dragging) return;
      n.x += n.vx;
      n.y += n.vy;
    });
  }

  _loop() {
    if (this.rafId) return;
    const step = () => {
      if (this.simTicksLeft > 0) {
        this._tick();
        this.simTicksLeft--;
        this._draw();
        this.rafId = requestAnimationFrame(step);
      } else {
        this.rafId = null;
        this._draw();
      }
    };
    this.rafId = requestAnimationFrame(step);
  }

  // --- rendering -------------------------------------------------------
  _draw() {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, this.width, this.height);
    ctx.save();
    ctx.translate(this.transform.x, this.transform.y);
    ctx.scale(this.transform.scale, this.transform.scale);

    ctx.lineWidth = 1 / this.transform.scale;
    this.edges.forEach((e) => {
      const a = this.nodes.get(e.source), b = this.nodes.get(e.target);
      if (!a || !b) return;
      ctx.strokeStyle = '#28323F';
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
      // arrowhead
      const angle = Math.atan2(b.y - a.y, b.x - a.x);
      const ex = b.x - Math.cos(angle) * (b.r + 3);
      const ey = b.y - Math.sin(angle) * (b.r + 3);
      const size = 4 / this.transform.scale;
      ctx.beginPath();
      ctx.moveTo(ex, ey);
      ctx.lineTo(ex - size * Math.cos(angle - 0.4), ey - size * Math.sin(angle - 0.4));
      ctx.lineTo(ex - size * Math.cos(angle + 0.4), ey - size * Math.sin(angle + 0.4));
      ctx.closePath();
      ctx.fillStyle = '#28323F';
      ctx.fill();
    });

    const showLabels = this.transform.scale > 0.55;
    this.nodes.forEach((n) => {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.color;
      ctx.fill();
      ctx.lineWidth = 1.4 / this.transform.scale;
      ctx.strokeStyle = n.border;
      ctx.stroke();

      if (showLabels) {
        const fontSize = 11 / this.transform.scale;
        ctx.font = `${fontSize}px IBM Plex Mono, monospace`;
        const textWidth = ctx.measureText(n.label).width;
        const padX = 4 / this.transform.scale;
        const padY = 2 / this.transform.scale;
        const labelY = n.y + n.r + 12 / this.transform.scale;

        ctx.fillStyle = 'rgba(10, 14, 20, 0.82)';
        ctx.beginPath();
        const rectX = n.x - textWidth / 2 - padX;
        const rectY = labelY - fontSize * 0.75 - padY;
        const rectW = textWidth + padX * 2;
        const rectH = fontSize + padY * 2;
        const radius = 3 / this.transform.scale;
        ctx.roundRect
          ? ctx.roundRect(rectX, rectY, rectW, rectH, radius)
          : ctx.rect(rectX, rectY, rectW, rectH);
        ctx.fill();

        ctx.fillStyle = '#9AA6B5';
        ctx.textAlign = 'center';
        ctx.fillText(n.label, n.x, labelY);
      }
    });
    ctx.restore();
  }

  // --- interaction -------------------------------------------------------
  _toWorld(px, py) {
    return {
      x: (px - this.transform.x) / this.transform.scale,
      y: (py - this.transform.y) / this.transform.scale,
    };
  }

  _nodeAt(px, py) {
    const { x, y } = this._toWorld(px, py);
    for (const n of this.nodes.values()) {
      const dx = n.x - x, dy = n.y - y;
      if (dx * dx + dy * dy <= (n.r + 3) * (n.r + 3)) return n;
    }
    return null;
  }

  _bindEvents() {
    const canvas = this.canvas;

    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      const n = this._nodeAt(px, py);
      if (n) {
        this.dragging = n;
      } else {
        this.panStart = { x: e.clientX - this.transform.x, y: e.clientY - this.transform.y };
      }
    });

    window.addEventListener('mousemove', (e) => {
      const rect = canvas.getBoundingClientRect();
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      if (this.dragging) {
        const w = this._toWorld(px, py);
        this.dragging.x = w.x;
        this.dragging.y = w.y;
        this._draw();
      } else if (this.panStart) {
        this.transform.x = e.clientX - this.panStart.x;
        this.transform.y = e.clientY - this.panStart.y;
        this._draw();
      } else if (px >= 0 && px <= this.width && py >= 0 && py <= this.height) {
        const hovered = this._nodeAt(px, py);
        if (hovered !== this.hoveredNode) {
          this.hoveredNode = hovered;
          canvas.style.cursor = hovered ? 'pointer' : 'grab';
        }
      }
    });

    window.addEventListener('mouseup', (e) => {
      if (this.dragging) {
        const rect = canvas.getBoundingClientRect();
        const px = e.clientX - rect.left, py = e.clientY - rect.top;
        const moved = this._nodeAt(px, py) === this.dragging;
        const node = this.dragging;
        this.dragging = null;
        this._kick();
        if (moved && this.onNodeClick) this.onNodeClick(node.id);
      }
      this.panStart = null;
    });

    canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      const before = this._toWorld(px, py);
      const factor = e.deltaY < 0 ? 1.1 : 0.9;
      this.transform.scale = Math.min(3, Math.max(0.25, this.transform.scale * factor));
      const after = this._toWorld(px, py);
      this.transform.x += (after.x - before.x) * this.transform.scale;
      this.transform.y += (after.y - before.y) * this.transform.scale;
      this._draw();
    }, { passive: false });
  }
}
