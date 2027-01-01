import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

// Example SLO thresholds aligned with prometheus-alerts.yaml examples only.
// Confirm approved production SLOs before treating these as release gates.
const errorRate = new Rate('gateway_errors');
const readyLatency = new Trend('gateway_ready_duration_ms', true);
const metricsLatency = new Trend('gateway_metrics_duration_ms', true);
const auditLatency = new Trend('gateway_audit_duration_ms', true);

const BASE_URL = (__ENV.BASE_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
const BEARER_TOKEN = __ENV.BEARER_TOKEN || '';

export const options = {
  scenarios: {
    baseline: {
      executor: 'ramping-vus',
      startVUs: 1,
      stages: [
        { duration: '15s', target: Number(__ENV.TARGET_VUS || 20) },
        { duration: '30s', target: Number(__ENV.TARGET_VUS || 20) },
        { duration: '10s', target: 0 },
      ],
      gracefulRampDown: '5s',
    },
  },
  thresholds: {
    // Matches prometheus-alerts.yaml example thresholds:
    // - AgentGatewayHighP95Latency: p95 > 2s
    // - AgentGatewayHigh5xxRate: 5xx ratio > 5%
    http_req_duration: ['p(95)<2000'],
    http_req_failed: ['rate<0.05'],
    gateway_errors: ['rate<0.05'],
  },
};

export default function () {
  // 1. Readiness probe (auth config + DB ping)
  const readyRes = http.get(`${BASE_URL}/health/ready`, {
    tags: { endpoint: 'health_ready' },
  });
  readyLatency.add(readyRes.timings.duration);
  const readyOk = check(readyRes, {
    'health/ready status is 200': (r) => r.status === 200,
  });
  errorRate.add(!readyOk);

  // 2. Prometheus scrape endpoint
  const metricsRes = http.get(`${BASE_URL}/metrics`, {
    tags: { endpoint: 'metrics' },
  });
  metricsLatency.add(metricsRes.timings.duration);
  const metricsOk = check(metricsRes, {
    'metrics status is 200': (r) => r.status === 200,
    'metrics exposes agent_gateway_requests_total': (r) =>
      r.body && r.body.includes('agent_gateway_requests_total'),
  });
  errorRate.add(!metricsOk);

  // 3. Optional authenticated audit read (requires BEARER_TOKEN with gateway.audit.read)
  if (BEARER_TOKEN) {
    const auditRes = http.get(`${BASE_URL}/audit`, {
      headers: { Authorization: `Bearer ${BEARER_TOKEN}` },
      tags: { endpoint: 'audit' },
    });
    auditLatency.add(auditRes.timings.duration);
    const auditOk = check(auditRes, {
      'audit status is 200': (r) => r.status === 200,
    });
    errorRate.add(!auditOk);
  }

  sleep(0.1);
}
