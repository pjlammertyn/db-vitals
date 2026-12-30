import { LitElement, html, svg } from 'lit';
import { customElement } from 'lit/decorators.js';
import { SignalWatcher } from '@lit-labs/signals';
import { activeWorkspace, currentSnapshot, nodeHealth } from '../state/store';
import type { HealthStatus, WorkspaceId } from '../state/types';

function statusColor(st: HealthStatus): string {
  switch (st) {
    case 'healthy': return 'var(--status-healthy)';
    case 'warning': return 'var(--status-warning)';
    case 'critical': return 'var(--status-critical)';
    default: return 'var(--status-offline)';
  }
}

@customElement('arch-map')
export class ArchMap extends SignalWatcher(LitElement) {
  createRenderRoot() {
    return this;
  }

  private drill(ws: WorkspaceId) {
    activeWorkspace.set(ws);
  }

  override render() {
    const s = currentSnapshot.get();
    const nh = nodeHealth.get();

    const panels: { x: number; y: number; title: string; metric: string; status: HealthStatus; ws: WorkspaceId }[] = [
      { x: 20, y: 20, title: 'Clients / Sessions', metric: s ? `${s.activeSessions} active` : 'offline', status: nh.clients, ws: 'activity' },
      { x: 260, y: 20, title: 'CPU / SQL Processes', metric: s ? `${s.cpuPct.toFixed(1)}%` : 'offline', status: nh.cpu, ws: 'waits' },
      { x: 500, y: 20, title: 'Memory / PLE', metric: s ? `${s.memUsedPct.toFixed(1)}% · PLE ${s.pleSec ?? '—'}s` : 'offline', status: nh.memory, ws: 'resources' },
      { x: 740, y: 20, title: 'Blocking / Locks', metric: s ? `${s.blockedCount} blocked (${s.maxBlockSec.toFixed(1)}s)` : 'offline', status: nh.blocking, ws: 'events' },
      { x: 20, y: 170, title: 'Background Tasks', metric: s ? `${s.batchReqSec.toFixed(1)} req/s` : 'offline', status: nh.background, ws: 'waits' },
      { x: 260, y: 170, title: 'Disk I/O & TempDB', metric: s ? `R ${s.ioReadStallMs.toFixed(1)} / W ${s.ioWriteStallMs.toFixed(1)} ms` : 'offline', status: nh.io, ws: 'resources' },
      { x: 500, y: 170, title: 'Host OS / Hypervisor', metric: s?.hostCpuPct !== undefined ? `${s.hostCpuPct.toFixed(1)}% CPU` : 'opt-in disabled', status: nh.system, ws: 'resources' },
      { x: 740, y: 170, title: 'Services / Agent / HA', metric: s ? 'monitored' : 'offline', status: nh.services, ws: 'ops' },
    ];

    return html`
      <div class="card">
        <h2>8-Panel Live Visual Architecture Overview</h2>
        <p class="muted">Click any node to drill down into its diagnostic workspace.</p>
        <svg class="arch-svg" viewBox="0 0 960 300" role="img" aria-label="Database architecture health diagram">
          <line class="flow-line" x1="220" y1="70" x2="260" y2="70" stroke="var(--accent)" stroke-width="2" />
          <line class="flow-line" x1="460" y1="70" x2="500" y2="70" stroke="var(--accent)" stroke-width="2" />
          <line class="flow-line" x1="700" y1="70" x2="740" y2="70" stroke="var(--accent)" stroke-width="2" />
          <line class="flow-line" x1="360" y1="120" x2="360" y2="170" stroke="var(--accent)" stroke-width="2" />
          <line class="flow-line" x1="600" y1="120" x2="600" y2="170" stroke="var(--accent)" stroke-width="2" />
          ${panels.map(
            (p) => svg`
              <g style="cursor:pointer" @click=${() => this.drill(p.ws)}>
                <rect
                  x=${p.x}
                  y=${p.y}
                  width="200"
                  height="100"
                  rx="8"
                  fill="var(--bg-muted)"
                  stroke=${statusColor(p.status)}
                  stroke-width="2.5"
                />
                <text x=${p.x + 12} y=${p.y + 28} fill="var(--text-main)" font-size="13" font-weight="700">${p.title}</text>
                <text x=${p.x + 12} y=${p.y + 58} fill="var(--text-main)" font-size="12">${p.metric}</text>
                <text x=${p.x + 12} y=${p.y + 84} fill=${statusColor(p.status)} font-size="11" font-weight="600">${p.status.toUpperCase()}</text>
              </g>
            `,
          )}
        </svg>
      </div>
    `;
  }
}
