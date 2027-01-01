import { LitElement, html, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import {
  activeAlarms,
  activeGroupId,
  activeTargetId,
  activeWorkspace,
  groupsList,
  isPlaybackMode,
  lastSSEStatus,
  playbackData,
  playbackTsMs,
  securityStatus,
  setTimePreset,
  targetsList,
  timeRange,
} from '../state/store';
import type { Alarm, SecurityStatus, Target, TargetGroup, TimePreset, WorkspaceId } from '../state/types';
import { apiFetch, closeSSE, connectTargetSSE, getAuthToken, setAuthToken } from '../api/client';

import './playback-scrubber';
import './fleet-heatmap';
import './arch-map';
import './ash-explorer';
import './waits-perfmon';
import './query-analytics';
import './events-panel';
import './resources-panel';
import './ops-panel';
import './audit-finops';
import './alarms-admin';

const WORKSPACES: { id: WorkspaceId; label: string }[] = [
  { id: 'fleet', label: 'Fleet' },
  { id: 'overview', label: 'Overview' },
  { id: 'activity', label: 'Activity & ASH' },
  { id: 'waits', label: 'Waits & Perfmon' },
  { id: 'queries', label: 'Queries & Plans' },
  { id: 'events', label: 'Blocking & Logs' },
  { id: 'resources', label: 'Memory / TempDB / IO' },
  { id: 'ops', label: 'DBs, HA & Jobs' },
  { id: 'audit', label: 'Health, Config & FinOps' },
  { id: 'alarms', label: 'Alarms & Admin' },
];

const PRESETS: Exclude<TimePreset, 'custom'>[] = ['15m', '1h', '6h', '24h', '7d', '30d', '90d'];

@customElement('db-vitals-app')
export class DbVitalsApp extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private authDialogOpen = false;
  @state() private tokenDraft = '';
  @state() private loadError = '';

  override connectedCallback() {
    super.connectedCallback();
    void this.bootstrap();
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    closeSSE();
  }

  private async bootstrap() {
    this.loadError = '';
    try {
      const [sec, groups, targets, alarms] = await Promise.all([
        apiFetch<SecurityStatus>('/api/v1/security/status'),
        apiFetch<TargetGroup[]>('/api/v1/groups'),
        apiFetch<Target[]>('/api/v1/targets'),
        apiFetch<Alarm[]>('/api/v1/alarms?state=active'),
      ]);
      securityStatus.set(sec);
      groupsList.set(groups || []);
      targetsList.set(targets || []);
      activeAlarms.set(alarms || []);
      if (!activeTargetId.get() && targets && targets.length > 0) {
        activeTargetId.set(targets[0].id);
        void connectTargetSSE(targets[0].id);
      }
    } catch (err) {
      this.loadError = err instanceof Error ? err.message : String(err);
    }
  }

  private onTargetChange(ev: Event) {
    const val = (ev.target as HTMLSelectElement).value || null;
    activeTargetId.set(val);
    isPlaybackMode.set(false);
    playbackData.set(null);
    playbackTsMs.set(null);
    if (val) void connectTargetSSE(val);
    else closeSSE();
  }

  private onGroupChange(ev: Event) {
    const val = (ev.target as HTMLSelectElement).value || null;
    activeGroupId.set(val);
  }

  private onTogglePlayback() {
    const next = !isPlaybackMode.get();
    isPlaybackMode.set(next);
    if (next) {
      closeSSE();
    } else {
      playbackData.set(null);
      playbackTsMs.set(null);
      if (activeTargetId.get()) void connectTargetSSE(activeTargetId.get()!);
    }
  }

  private submitToken(ev: Event) {
    ev.preventDefault();
    setAuthToken(this.tokenDraft);
    this.tokenDraft = '';
    this.authDialogOpen = false;
    void this.bootstrap();
  }

  override render() {
    const sec = securityStatus.get();
    const ws = activeWorkspace.get();
    const tr = timeRange.get();
    const targets = targetsList.get();
    const groups = groupsList.get();
    const alarms = activeAlarms.get();
    const critCount = alarms.filter((a) => a.severity === 'critical' || a.severity === 'high').length;
    const warnCount = alarms.filter((a) => a.severity === 'medium' || a.severity === 'low').length;
    const unsafe = sec && (!sec.redactionEnabled || sec.unsafeTargetsCount > 0);

    return html`
      ${unsafe
        ? html`
            <div class="security-banner" role="alert">
              <span>
                SECURITY WARNING:
                ${!sec.redactionEnabled ? 'SQL literal redaction is DISABLED (--unsafe-allow-raw-literals). ' : ''}
                ${sec.unsafeTargetsCount > 0 ? `${sec.unsafeTargetsCount} target(s) use trust-cert-unsafe TLS.` : ''}
              </span>
              <button class="btn" type="button" @click=${() => activeWorkspace.set('alarms')}>Review Security</button>
            </div>
          `
        : nothing}

      <header class="topbar">
        <span class="brand">db-vitals</span>
        <select aria-label="Filter group" .value=${activeGroupId.get() || ''} @change=${this.onGroupChange}>
          <option value="">All groups</option>
          ${groups.map((g) => html`<option value=${g.id}>${g.name}</option>`)}
        </select>
        <select aria-label="Select target" .value=${activeTargetId.get() || ''} @change=${this.onTargetChange}>
          <option value="">Select target…</option>
          ${targets.map((t) => html`<option value=${t.id}>${t.name} (${t.engine} · ${t.platform})</option>`)}
        </select>
        <div role="group" aria-label="Time range">
          ${PRESETS.map(
            (p) => html`
              <button
                class="btn ${tr.preset === p ? 'btn-primary' : ''}"
                type="button"
                @click=${() => setTimePreset(p)}
              >
                ${p}
              </button>
            `,
          )}
        </div>
        <span class="spacer"></span>
        <button
          class="btn ${critCount > 0 ? 'badge-critical' : warnCount > 0 ? 'badge-warning' : 'badge-healthy'}"
          type="button"
          @click=${() => activeWorkspace.set('alarms')}
        >
          Alarms: ${critCount} crit / ${warnCount} warn
        </button>
        <button class="btn ${isPlaybackMode.get() ? 'btn-primary' : ''}" type="button" @click=${this.onTogglePlayback}>
          ${isPlaybackMode.get() ? 'Exit Playback (Live)' : `Time Travel · Live (${lastSSEStatus.get()})`}
        </button>
        <button class="btn" type="button" @click=${() => (this.authDialogOpen = true)}>
          ${getAuthToken() ? 'Auth ✓' : 'Token'}
        </button>
      </header>

      ${isPlaybackMode.get() ? html`<playback-scrubber></playback-scrubber>` : nothing}

      <nav class="workspace-nav" role="tablist" aria-label="Workspaces">
        ${WORKSPACES.map(
          (w) => html`
            <button
              type="button"
              role="tab"
              aria-selected=${ws === w.id ? 'true' : 'false'}
              @click=${() => activeWorkspace.set(w.id)}
            >
              ${w.label}
            </button>
          `,
        )}
      </nav>

      <main class="main-content">
        ${this.loadError
          ? html`<div class="card badge-warning">API connection notice: ${this.loadError}</div>`
          : nothing}
        ${this.renderWorkspace(ws)}
      </main>

      ${this.authDialogOpen
        ? html`
            <dialog open class="card" aria-label="In-memory API token">
              <form @submit=${this.submitToken}>
                <h3>Set In-Memory Bearer Token</h3>
                <p class="muted">Never persisted to browser storage or URLs.</p>
                <div class="toolbar">
                  <input
                    type="password"
                    autocomplete="off"
                    placeholder="Bearer token"
                    .value=${this.tokenDraft}
                    @input=${(e: Event) => (this.tokenDraft = (e.target as HTMLInputElement).value)}
                  />
                  <button class="btn btn-primary" type="submit">Apply</button>
                  <button class="btn" type="button" @click=${() => (this.authDialogOpen = false)}>Cancel</button>
                </div>
              </form>
            </dialog>
          `
        : nothing}
    `;
  }

  private renderWorkspace(ws: WorkspaceId) {
    switch (ws) {
      case 'fleet':
        return html`<fleet-heatmap></fleet-heatmap>`;
      case 'overview':
        return html`<arch-map></arch-map>`;
      case 'activity':
        return html`<ash-explorer></ash-explorer>`;
      case 'waits':
        return html`<waits-perfmon></waits-perfmon>`;
      case 'queries':
        return html`<query-analytics></query-analytics>`;
      case 'events':
        return html`<events-panel></events-panel>`;
      case 'resources':
        return html`<resources-panel></resources-panel>`;
      case 'ops':
        return html`<ops-panel></ops-panel>`;
      case 'audit':
        return html`<audit-finops></audit-finops>`;
      case 'alarms':
        return html`<alarms-admin></alarms-admin>`;
    }
  }
}
