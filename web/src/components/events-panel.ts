import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeTargetId, timeRange } from '../state/store';
import { apiFetch, downloadWithAuth } from '../api/client';

@customElement('events-panel')
export class EventsPanel extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  @state() private tab: 'blocking' | 'events' | 'error_log' = 'blocking';
  @state() private blocked: Record<string, unknown>[] = [];
  @state() private events: Record<string, unknown>[] = [];
  @state() private errorLog: Record<string, unknown>[] = [];
  @state() private search = '';

  override connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  private async load() {
    const tid = activeTargetId.get();
    if (!tid) return;
    const tr = timeRange.get();
    const [b, ev, el] = await Promise.all([
      apiFetch<{ blocked: Record<string, unknown>[] }>(`/api/v1/targets/${encodeURIComponent(tid)}/blocking?include_reports=true`).catch(() => ({ blocked: [] })),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/events?from=${tr.fromMs}&to=${tr.toMs}`).catch(() => []),
      apiFetch<Record<string, unknown>[]>(`/api/v1/targets/${encodeURIComponent(tid)}/error-log?from=${tr.fromMs}&to=${tr.toMs}&q=${encodeURIComponent(this.search)}`).catch(() => []),
    ]);
    this.blocked = b.blocked || [];
    this.events = ev || [];
    this.errorLog = el || [];
  }

  override render() {
    const tid = activeTargetId.get() || '';
    return html`
      <div class="card">
        <div class="subtabs" role="tablist">
          <button type="button" role="tab" aria-selected=${this.tab === 'blocking' ? 'true' : 'false'} @click=${() => (this.tab = 'blocking')}>Blocking Chains</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'events' ? 'true' : 'false'} @click=${() => (this.tab = 'events')}>Deadlocks &amp; Diagnostic Events</button>
          <button type="button" role="tab" aria-selected=${this.tab === 'error_log' ? 'true' : 'false'} @click=${() => (this.tab = 'error_log')}>Error Log</button>
        </div>

        ${this.tab === 'blocking'
          ? html`
              <div class="table-wrapper" tabindex="0" role="region" aria-label="Blocking sessions">
                <table>
                  <thead><tr><th>Victim Session</th><th>Lead Blocker</th><th>Wait</th><th>Database</th><th>Duration ms</th></tr></thead>
                  <tbody>
                    ${this.blocked.map(
                      (b) => html`
                        <tr>
                          <td>${String(b['session_id'] ?? '')}</td>
                          <td>${String(b['blocking_pid'] ?? '')}</td>
                          <td>${String(b['wait_event'] ?? '')}</td>
                          <td>${String(b['database_name'] ?? '')}</td>
                          <td>${String(b['duration_ms'] ?? 0)}</td>
                        </tr>
                      `,
                    )}
                  </tbody>
                </table>
              </div>
            `
          : this.tab === 'events'
            ? html`
                <div class="table-wrapper" tabindex="0" role="region" aria-label="Diagnostic events">
                  <table>
                    <thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Summary</th><th>Export</th></tr></thead>
                    <tbody>
                      ${this.events.map(
                        (e) => html`
                          <tr>
                            <td>${new Date(Number(e['ts_ms'] ?? 0)).toISOString()}</td>
                            <td>${String(e['event_type'] ?? '')}</td>
                            <td><span class="badge badge-${e['severity'] === 'critical' ? 'critical' : 'warning'}">${String(e['severity'] ?? '')}</span></td>
                            <td>${String(e['summary'] ?? '')}</td>
                            <td>
                              <button class="btn" type="button" @click=${() => void downloadWithAuth(`/api/v1/targets/${encodeURIComponent(tid)}/events/${String(e['id'])}/export`, `event-${String(e['id'])}.xdl`)}>
                                Export
                              </button>
                            </td>
                          </tr>
                        `,
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`
                <div class="toolbar">
                  <input placeholder="Search error log…" .value=${this.search} @change=${(e: Event) => { this.search = (e.target as HTMLInputElement).value; void this.load(); }} />
                  <button class="btn" type="button" @click=${() => void this.load()}>Search</button>
                </div>
                <div class="table-wrapper" tabindex="0" role="region" aria-label="Error log">
                  <table>
                    <thead><tr><th>Time</th><th>Severity</th><th>Summary</th></tr></thead>
                    <tbody>
                      ${this.errorLog.map(
                        (e) => html`<tr><td>${new Date(Number(e['ts_ms'] ?? 0)).toISOString()}</td><td>${String(e['severity'] ?? '')}</td><td>${String(e['summary'] ?? '')}</td></tr>`,
                      )}
                    </tbody>
                  </table>
                </div>
              `}
      </div>
    `;
  }
}
