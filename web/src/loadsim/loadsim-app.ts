import { LitElement, html, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import {
  aggregateQps,
  announcement,
  applyPreset,
  busyAction,
  connectLoadsimStream,
  disconnectLoadsimStream,
  errorBanner,
  presets,
  refreshState,
  saveConfig,
  selectedTarget,
  selectedTargetId,
  setAllRunning,
  sseStatus,
  targetAction,
  targets,
  type HistoryPoint,
  type TargetConfig,
  type TargetSnapshot,
} from './store';

type MixKey = 'selectPct' | 'insertPct' | 'updatePct' | 'deletePct' | 'reportingPct' | 'tempdbPct';

const MIX_FIELDS: { key: MixKey; label: string; colorClass: string }[] = [
  { key: 'selectPct', label: 'SELECT (Reads)', colorClass: 'mix-select' },
  { key: 'insertPct', label: 'INSERT (New Orders / Rentals)', colorClass: 'mix-insert' },
  { key: 'updatePct', label: 'UPDATE (Stock / Customers)', colorClass: 'mix-update' },
  { key: 'deletePct', label: 'DELETE (Synthetic Cleanup)', colorClass: 'mix-delete' },
  { key: 'reportingPct', label: 'Reporting (Multi-Join Agg)', colorClass: 'mix-reporting' },
  { key: 'tempdbPct', label: 'TempDB / work_mem Spills', colorClass: 'mix-tempdb' },
];

function cloneCfg(c: TargetConfig): TargetConfig {
  return { ...c };
}

function mixTotal(c: TargetConfig): number {
  return c.selectPct + c.insertPct + c.updatePct + c.deletePct + c.reportingPct + c.tempdbPct;
}

function normalizeMix(c: TargetConfig): TargetConfig {
  const next = cloneCfg(c);
  const sum = mixTotal(next);
  if (sum <= 0) {
    next.selectPct = 100;
    next.insertPct = 0;
    next.updatePct = 0;
    next.deletePct = 0;
    next.reportingPct = 0;
    next.tempdbPct = 0;
    return next;
  }
  const scaled = MIX_FIELDS.map((f) => ({
    key: f.key,
    exact: (next[f.key] / sum) * 100,
    val: Math.floor((next[f.key] / sum) * 100),
  }));
  let remainder = 100 - scaled.reduce((a, b) => a + b.val, 0);
  scaled
    .slice()
    .sort((a, b) => (b.exact - b.val) - (a.exact - a.val))
    .forEach((item) => {
      if (remainder > 0) {
        item.val += 1;
        remainder -= 1;
      }
    });
  for (const item of scaled) {
    next[item.key] = item.val;
  }
  return next;
}

@customElement('loadsim-app')
export class LoadsimApp extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private draft: TargetConfig | null = null;
  @state() private draftTargetId = '';
  @state() private dirty = false;
  @state() private autoApply = true;

  private autoApplyTimer: number | null = null;

  override connectedCallback() {
    super.connectedCallback();
    void refreshState();
    connectLoadsimStream();
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    disconnectLoadsimStream();
    if (this.autoApplyTimer !== null) {
      window.clearTimeout(this.autoApplyTimer);
      this.autoApplyTimer = null;
    }
  }

  private ensureDraft(t: TargetSnapshot): TargetConfig {
    if (!this.draft || this.draftTargetId !== t.id || (!this.dirty && this.draft.preset !== t.config.preset)) {
      this.draft = cloneCfg(t.config);
      this.draftTargetId = t.id;
      this.dirty = false;
    } else if (!this.dirty && this.draft.running !== t.config.running) {
      this.draft = cloneCfg(t.config);
    }
    return this.draft;
  }

  private selectTarget(id: string) {
    selectedTargetId.set(id);
    const found = targets.get().find((t) => t.id === id);
    if (found) {
      this.draft = cloneCfg(found.config);
      this.draftTargetId = found.id;
      this.dirty = false;
    }
  }

  private updateDraft(patch: Partial<TargetConfig>, fromAutoApplyAllowed = true) {
    if (!this.draft) return;
    this.draft = { ...this.draft, ...patch, preset: 'custom' };
    this.dirty = true;
    if (fromAutoApplyAllowed && this.autoApply && mixTotal(this.draft) === 100) {
      this.scheduleAutoApply();
    }
  }

  private scheduleAutoApply() {
    if (this.autoApplyTimer !== null) window.clearTimeout(this.autoApplyTimer);
    const id = this.draftTargetId;
    this.autoApplyTimer = window.setTimeout(() => {
      this.autoApplyTimer = null;
      if (this.draft && this.draftTargetId === id && mixTotal(this.draft) === 100) {
        const cur = selectedTarget.get();
        if (cur && cur.configured) {
          void saveConfig(id, { ...this.draft, running: cur.config.running }).then((ok) => {
            if (ok) this.dirty = false;
          });
        }
      }
    }, 280);
  }

  private async submitDraft(t: TargetSnapshot) {
    if (!this.draft) return;
    const ok = await saveConfig(t.id, { ...this.draft, running: t.config.running });
    if (ok) this.dirty = false;
  }

  private onNormalize(t: TargetSnapshot) {
    if (!this.draft) return;
    this.draft = normalizeMix(this.draft);
    this.dirty = true;
    if (this.autoApply && t.configured) {
      void this.submitDraft(t);
    }
  }

  private async onPresetClick(t: TargetSnapshot, presetId: string) {
    this.dirty = false;
    await applyPreset(t.id, presetId);
    const fresh = targets.get().find((x) => x.id === t.id);
    if (fresh) {
      this.draft = cloneCfg(fresh.config);
      this.draftTargetId = fresh.id;
    }
  }

  private renderSparkline(history: HistoryPoint[]) {
    if (!history || history.length < 2) {
      return html`<p class="muted">Waiting for live samples…</p>`;
    }
    const w = 600;
    const h = 92;
    const maxQps = Math.max(10, ...history.map((p) => p.qps));
    const maxP95 = Math.max(20, ...history.map((p) => p.p95Ms));
    const stepX = w / (history.length - 1);

    const qpsPts = history.map((p, i) => `${(i * stepX).toFixed(1)},${(h - 8 - (p.qps / maxQps) * (h - 18)).toFixed(1)}`).join(' ');
    const p95Pts = history.map((p, i) => `${(i * stepX).toFixed(1)},${(h - 8 - (p.p95Ms / maxP95) * (h - 18)).toFixed(1)}`).join(' ');

    return html`
      <svg class="spark-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="60-second QPS and P95 latency sparkline">
        <polyline fill="none" stroke="var(--accent)" stroke-width="2.2" points=${qpsPts}></polyline>
        <polyline fill="none" stroke="var(--status-warning)" stroke-width="1.8" stroke-dasharray="4 3" points=${p95Pts}></polyline>
      </svg>
      <div class="toolbar muted" style="margin-bottom:0">
        <span><span class="legend-dot" style="background:var(--accent)"></span>QPS (max ${maxQps.toFixed(0)})</span>
        <span><span class="legend-dot" style="background:var(--status-warning)"></span>P95 Latency (max ${maxP95.toFixed(1)} ms)</span>
        <span class="spacer"></span>
        <span>Last ${history.length}s</span>
      </div>
    `;
  }

  override render() {
    const list = targets.get();
    const t = selectedTarget.get();
    const err = errorBanner.get();
    const presetList = presets.get();
    const busy = busyAction.get();
    const draft = t ? this.ensureDraft(t) : null;
    const totalPct = draft ? mixTotal(draft) : 100;

    return html`
      <div class="visually-hidden" aria-live="polite">${announcement.get()}</div>

      <header class="sim-header">
        <span class="sim-brand">db-vitals Load Simulator</span>
        <span class="badge ${sseStatus.get() === 'live' ? 'badge-healthy' : 'badge-warning'}">
          SSE: ${sseStatus.get()}
        </span>
        <span class="badge">Total QPS: ${aggregateQps.get().toFixed(1)}</span>
        <span class="spacer"></span>
        ${list.length > 1
          ? html`
              <button class="btn btn-success" type="button" @click=${() => setAllRunning(true)}>Start All</button>
              <button class="btn" type="button" @click=${() => setAllRunning(false)}>Stop All</button>
            `
          : nothing}
      </header>

      <div class="sim-tabs" role="tablist" aria-label="Simulated database targets">
        ${list.map(
          (item) => html`
            <button
              type="button"
              role="tab"
              aria-selected=${t?.id === item.id ? 'true' : 'false'}
              @click=${() => this.selectTarget(item.id)}
            >
              <span class="status-dot dot-${item.status}" aria-hidden="true"></span>
              <strong>${item.label}</strong>
              <span class="muted">${item.schemaName}</span>
              <span class="badge">${item.qps.toFixed(1)} qps</span>
            </button>
          `,
        )}
      </div>

      <main class="sim-main">
        ${err ? html`<div class="card badge-critical" role="alert">${err}</div>` : nothing}
        ${list.length > 0 && list.every((item) => !item.configured)
          ? html`
              <div class="card badge-warning" role="status">
                No target DSNs configured. Pass <code>LOADSIM_PG_DSN</code> and/or <code>LOADSIM_MSSQL_DSN</code> to enable simulation targets.
              </div>
            `
          : nothing}
        ${!t || !draft
          ? html`<div class="card"><p class="muted">Connecting to load simulator API…</p></div>`
          : html`
              <section class="card" aria-label="Target status and quick actions">
                <div class="toolbar" style="margin-bottom:0">
                  <div>
                    <strong style="font-size:1.05rem">${t.label} — ${t.schemaName}</strong>
                    <span class="badge badge-${t.status === 'running' ? 'healthy' : t.status === 'error' ? 'critical' : t.status === 'ready' ? 'healthy' : 'offline'}" style="margin-left:0.4rem">
                      ${t.status}
                    </span>
                    ${t.lastError ? html`<div class="muted" style="color:var(--status-critical)">${t.lastError}</div>` : nothing}
                  </div>
                  <span class="spacer"></span>
                  <button
                    class="btn ${t.config.running ? '' : 'btn-success'}"
                    type="button"
                    ?disabled=${!t.configured || busy !== ''}
                    @click=${() => targetAction(t.id, t.config.running ? 'stop' : 'start')}
                  >
                    ${t.config.running ? 'Stop Load' : 'Start Load'}
                  </button>
                  <button
                    class="btn"
                    type="button"
                    ?disabled=${!t.connected}
                    @click=${() => targetAction(t.id, 'trigger/blocking')}
                  >
                    Trigger Blocking
                  </button>
                  <button
                    class="btn"
                    type="button"
                    ?disabled=${!t.connected}
                    @click=${() => targetAction(t.id, 'trigger/deadlock')}
                  >
                    Trigger Deadlock
                  </button>
                  <button
                    class="btn btn-danger"
                    type="button"
                    ?disabled=${!t.connected}
                    @click=${() => targetAction(t.id, 'reset')}
                  >
                    Reset Synthetic Rows
                  </button>
                </div>
              </section>

              <section class="kpi-grid" aria-label="Live metrics">
                <div class="kpi-card">
                  <div class="kpi-label">Throughput</div>
                  <div class="kpi-value">${t.qps.toFixed(1)} <span class="muted">ops/s</span></div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Latency (Avg / P95)</div>
                  <div class="kpi-value">${t.avgLatencyMs.toFixed(1)} / ${t.p95LatencyMs.toFixed(1)} <span class="muted">ms</span></div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Connections (Active / Target)</div>
                  <div class="kpi-value">${t.activeWorkers} / ${t.config.connections}</div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Total Ops / Errors</div>
                  <div class="kpi-value">${t.totalOps.toLocaleString()} / ${t.totalErrors}</div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Blocks / Deadlocks</div>
                  <div class="kpi-value">${t.blocksRun} / ${t.deadlocksHit}</div>
                </div>
              </section>

              <section class="card" aria-label="Throughput and latency history">
                ${this.renderSparkline(t.history)}
                <div class="ops-grid" style="margin-top:0.65rem">
                  <div class="op-pill"><span>SELECT</span><strong>${t.ops.select}</strong></div>
                  <div class="op-pill"><span>INSERT</span><strong>${t.ops.insert}</strong></div>
                  <div class="op-pill"><span>UPDATE</span><strong>${t.ops.update}</strong></div>
                  <div class="op-pill"><span>DELETE</span><strong>${t.ops.delete}</strong></div>
                  <div class="op-pill"><span>Report</span><strong>${t.ops.reporting}</strong></div>
                  <div class="op-pill"><span>TempDB</span><strong>${t.ops.tempdb}</strong></div>
                  <div class="op-pill"><span>Slow</span><strong>${t.ops.slow}</strong></div>
                </div>
              </section>

              <section aria-label="Workload presets">
                <h2 style="font-size:0.95rem;margin:0 0 0.5rem">Workload Presets</h2>
                <div class="preset-row">
                  ${presetList.map(
                    (p) => html`
                      <button
                        class="preset-btn"
                        type="button"
                        aria-pressed=${t.config.preset === p.id ? 'true' : 'false'}
                        ?disabled=${!t.configured}
                        @click=${() => this.onPresetClick(t, p.id)}
                      >
                        <span class="preset-title">${p.label}</span>
                        <span class="preset-meta">${p.inspiredBy}</span>
                        <span class="muted">${p.description}</span>
                      </button>
                    `,
                  )}
                </div>
              </section>

              <section class="sim-controls-grid" aria-label="Live workload controls">
                <div class="card">
                  <div class="toolbar" style="margin-bottom:0.5rem">
                    <h2 style="margin:0">Operation Mix</h2>
                    <span class="badge ${totalPct === 100 ? 'badge-healthy' : 'badge-critical'}">
                      Sum: ${totalPct}%
                    </span>
                    <span class="spacer"></span>
                    ${totalPct !== 100
                      ? html`<button class="btn" type="button" @click=${() => this.onNormalize(t)}>Normalize 100%</button>`
                      : nothing}
                  </div>

                  <div class="mix-bar" role="img" aria-label="Operation mix percentage distribution">
                    ${MIX_FIELDS.map((f) => {
                      const pct = draft[f.key];
                      const width = totalPct > 0 ? (pct / totalPct) * 100 : 0;
                      return pct > 0
                        ? html`<div class=${f.colorClass} style="width:${width.toFixed(1)}%" title="${f.label}: ${pct}%"></div>`
                        : nothing;
                    })}
                  </div>

                  ${MIX_FIELDS.map(
                    (f) => html`
                      <div class="slider-row">
                        <div class="slider-head">
                          <label for="${t.id}-${f.key}">
                            <span class="legend-dot ${f.colorClass}"></span>${f.label}
                          </label>
                          <span class="slider-val">${draft[f.key]}%</span>
                        </div>
                        <input
                          id="${t.id}-${f.key}"
                          type="range"
                          min="0"
                          max="100"
                          step="1"
                          .value=${String(draft[f.key])}
                          aria-valuetext="${draft[f.key]} percent"
                          @input=${(e: Event) => {
                            const val = Number((e.target as HTMLInputElement).value);
                            this.updateDraft({ [f.key]: val } as Partial<TargetConfig>);
                          }}
                        />
                      </div>
                    `,
                  )}
                </div>

                <div class="card">
                  <h2>Concurrency, Pacing &amp; Fault Injection</h2>

                  <div class="slider-row">
                    <div class="slider-head">
                      <label for="${t.id}-conns">Concurrent Connections</label>
                      <span class="slider-val">${draft.connections}</span>
                    </div>
                    <input
                      id="${t.id}-conns"
                      type="range"
                      min="1"
                      max="64"
                      step="1"
                      .value=${String(draft.connections)}
                      aria-valuetext="${draft.connections} connections"
                      @input=${(e: Event) => this.updateDraft({ connections: Number((e.target as HTMLInputElement).value) })}
                    />
                  </div>

                  <div class="slider-row">
                    <div class="slider-head">
                      <label for="${t.id}-think">Think Time (ms)</label>
                      <span class="slider-val">${draft.thinkTimeMs} ms</span>
                    </div>
                    <input
                      id="${t.id}-think"
                      type="range"
                      min="0"
                      max="2000"
                      step="10"
                      .value=${String(draft.thinkTimeMs)}
                      aria-valuetext="${draft.thinkTimeMs} milliseconds"
                      @input=${(e: Event) => this.updateDraft({ thinkTimeMs: Number((e.target as HTMLInputElement).value) })}
                    />
                  </div>

                  <div class="slider-row">
                    <div class="slider-head">
                      <label for="${t.id}-qps">Target QPS Cap (0 = Unlimited)</label>
                      <span class="slider-val">${draft.targetQps === 0 ? 'Unlimited' : `${draft.targetQps} ops/s`}</span>
                    </div>
                    <input
                      id="${t.id}-qps"
                      type="range"
                      min="0"
                      max="1000"
                      step="10"
                      .value=${String(draft.targetQps)}
                      aria-valuetext="${draft.targetQps === 0 ? 'unlimited' : `${draft.targetQps} operations per second`}"
                      @input=${(e: Event) => this.updateDraft({ targetQps: Number((e.target as HTMLInputElement).value) })}
                    />
                  </div>

                  <div class="switch-row">
                    <label for="${t.id}-blk-en">Periodic Blocking Chains</label>
                    <input
                      id="${t.id}-blk-en"
                      type="checkbox"
                      .checked=${draft.blockingEnabled}
                      @change=${(e: Event) => this.updateDraft({ blockingEnabled: (e.target as HTMLInputElement).checked })}
                    />
                  </div>
                  ${draft.blockingEnabled
                    ? html`
                        <div class="inline-nums">
                          <label>Every (s)
                            <input type="number" min="5" max="120" .value=${String(draft.blockingEverySec)}
                              @change=${(e: Event) => this.updateDraft({ blockingEverySec: Number((e.target as HTMLInputElement).value) })} />
                          </label>
                          <label>Hold (s)
                            <input type="number" min="1" max="30" .value=${String(draft.blockingHoldSec)}
                              @change=${(e: Event) => this.updateDraft({ blockingHoldSec: Number((e.target as HTMLInputElement).value) })} />
                          </label>
                          <label>Victims
                            <input type="number" min="1" max="8" .value=${String(draft.blockingVictims)}
                              @change=${(e: Event) => this.updateDraft({ blockingVictims: Number((e.target as HTMLInputElement).value) })} />
                          </label>
                        </div>
                      `
                    : nothing}

                  <div class="switch-row">
                    <label for="${t.id}-dl-en">Periodic Deadlock Pairs</label>
                    <input
                      id="${t.id}-dl-en"
                      type="checkbox"
                      .checked=${draft.deadlocksEnabled}
                      @change=${(e: Event) => this.updateDraft({ deadlocksEnabled: (e.target as HTMLInputElement).checked })}
                    />
                  </div>
                  ${draft.deadlocksEnabled
                    ? html`
                        <div class="inline-nums">
                          <label>Every (s)
                            <input type="number" min="10" max="120" .value=${String(draft.deadlocksEverySec)}
                              @change=${(e: Event) => this.updateDraft({ deadlocksEverySec: Number((e.target as HTMLInputElement).value) })} />
                          </label>
                        </div>
                      `
                    : nothing}

                  <div class="switch-row">
                    <label for="${t.id}-slow-en">Inject Slow Queries (~4%)</label>
                    <input
                      id="${t.id}-slow-en"
                      type="checkbox"
                      .checked=${draft.slowQueryEnabled}
                      @change=${(e: Event) => this.updateDraft({ slowQueryEnabled: (e.target as HTMLInputElement).checked })}
                    />
                  </div>
                  ${draft.slowQueryEnabled
                    ? html`
                        <div class="inline-nums">
                          <label>Delay (ms)
                            <input type="number" min="200" max="5000" step="100" .value=${String(draft.slowQueryMs)}
                              @change=${(e: Event) => this.updateDraft({ slowQueryMs: Number((e.target as HTMLInputElement).value) })} />
                          </label>
                        </div>
                      `
                    : nothing}

                  <div class="toolbar" style="margin-top:0.8rem;margin-bottom:0">
                    <label style="display:inline-flex;align-items:center;gap:0.35rem;font-size:0.85rem">
                      <input
                        type="checkbox"
                        .checked=${this.autoApply}
                        @change=${(e: Event) => (this.autoApply = (e.target as HTMLInputElement).checked)}
                      />
                      Auto-apply changes
                    </label>
                    <span class="spacer"></span>
                    <button
                      class="btn btn-primary"
                      type="button"
                      ?disabled=${!t.configured || totalPct !== 100 || busy !== ''}
                      @click=${() => this.submitDraft(t)}
                    >
                      Apply Changes
                    </button>
                  </div>
                </div>
              </section>

              <section class="card" aria-label="Recent simulator activity">
                <h2>Recent Events</h2>
                ${t.recentEvents.length === 0
                  ? html`<p class="muted">No events recorded yet.</p>`
                  : html`
                      <ul class="event-list">
                        ${t.recentEvents.map(
                          (ev) => html`
                            <li class="event-item event-${ev.level}">
                              <span class="muted">${new Date(ev.tsMs).toLocaleTimeString()}</span>
                              ${ev.message}
                            </li>
                          `,
                        )}
                      </ul>
                    `}
              </section>
            `}
      </main>
    `;
  }
}
