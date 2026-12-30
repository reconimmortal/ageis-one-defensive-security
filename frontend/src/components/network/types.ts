export interface NetworkTimeSeriesPoint {
  timestamp: string;
  inbound_bytes: number;
  outbound_bytes: number;
  internal_bytes: number;
  flow_count: number;
}

export interface NetworkDashboardOverview {
  tenant_id: string;
  window: string;
  total_assets: number;
  authorized_assets: number;
  unauthorized_flagged_assets: number;
  discovered_assets: number;
  active_adapters: number;
  total_flow_count: number;
  total_bytes_inbound: number;
  total_bytes_outbound: number;
  total_bytes_internal: number;
  protocol_distribution: Record<string, number>;
  telemetry_health: {
    status: string;
    coverage_pct: number;
    monitored_adapters: number;
    dropped_backpressure_events: number;
    memory_utilization_mb: number;
  };
  time_series: NetworkTimeSeriesPoint[];
  generated_at: string;
}

export interface NetworkRuleDetection {
  alert_id: string;
  rule_id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: number;
  timestamp: string;
  src_ip?: string;
  dst_ip?: string;
  description: string;
  technique_id?: string;
}

export interface NetworkThreatMonitoring {
  tenant_id: string;
  total_network_alerts: number;
  severity_breakdown: Record<string, number>;
  rule_detections: NetworkRuleDetection[];
  top_suspicious_sources: Array<{ ip: string; alert_count: number; risk_score: number }>;
  top_suspicious_destinations: Array<{ ip: string; alert_count: number; risk_score: number }>;
  threat_intel_matches: unknown[];
  dns_security_events: Array<{
    query: string;
    resolved_ip: string;
    src_ip: string;
    timestamp: string;
    response_code: string;
  }>;
  correlated_network_incidents: unknown[];
  generated_at: string;
}

export interface NetworkAssetRecord {
  asset_id: string;
  tenant_id: string;
  ip_address: string;
  mac_address?: string;
  hostname?: string;
  asset_type?: string;
  vendor?: string;
  os_fingerprint?: string;
  confidence_device: number;
  confidence_os: number;
  confidence_service: number;
  lifecycle_status: 'DISCOVERED' | 'PARTIALLY_FINGERPRINTED' | 'FINGERPRINTED' | 'AUTHORIZED' | 'FLAGGED_UNAUTHORIZED';
  is_authorized: boolean;
  authorized_by?: string;
  authorized_at?: string;
  first_seen_at?: string;
  last_seen_at?: string;
  open_ports: number[];
  metadata: Record<string, unknown>;
}

export interface NetworkInvestigation {
  tenant_id: string;
  asset: NetworkAssetRecord;
  observed_flows: Array<{
    flow_id: string;
    src_ip: string;
    dst_ip: string;
    src_port: number;
    dst_port: number;
    protocol: string;
    app_protocol?: string;
    bytes_sent: number;
    bytes_received: number;
    direction: string;
    timestamp: string;
  }>;
  dns_correlations: Array<{
    query: string;
    resolved_ip: string;
    src_ip: string;
    timestamp: string;
    response_code: string;
  }>;
  ioc_matches: unknown[];
  incident_timelines: unknown[];
  ai_summary?: {
    hypothesis_badge: string;
    summary: string;
    recommended_actions: string[];
    confidence_assessment: string;
  };
  analyst_notes: unknown[];
  generated_at: string;
}

export interface NetworkAdapterHealth {
  adapter_id: string;
  adapter_name: string;
  adapter_type: string;
  telemetry_scope: string;
  is_active: boolean;
  last_heartbeat?: string;
  status: string;
  queue_depth: number;
  queue_bytes: number;
}

export interface NetworkHealthResponse {
  tenant_id: string;
  health_status: string;
  active_adapters_count: number;
  adapters: NetworkAdapterHealth[];
  total_ingested_events: number;
  total_ingested_bytes: number;
  current_eps: number;
  current_mbps: number;
  queue_utilization_pct: number;
  dropped_backpressure_events: number;
  rejected_spoof_attempts: number;
  processing_latency_ms: number;
  generated_at: string;
}

export interface ReportGenerateResponse {
  report_id: string;
  tenant_id: string;
  title: string;
  generated_at: string;
  window_hours: number;
  executive_summary: { posture_score?: number; [key: string]: unknown };
  data_coverage_limitations: Record<string, unknown>;
  asset_inventory: unknown[];
  traffic_statistics: Record<string, unknown>;
  detection_findings: unknown[];
  dns_findings: unknown[];
  threat_intel_matches: unknown[];
  remediation_recommendations: unknown[];
  mitre_attack_mappings: unknown[];
  evidence_count: number;
  hmac_signature: string;
}
