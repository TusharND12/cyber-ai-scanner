import mongoose from 'mongoose';

const vulnerabilitySchema = new mongoose.Schema({
  type: { type: String, required: true },
  severity: { type: String, enum: ['High', 'Medium', 'Low'], required: true },
  description: { type: String, required: true },
  evidence: { type: String },
  recommendation: { type: String },
  cwe: { type: String }
}, { _id: false });

const attackResultSchema = new mongoose.Schema({
  attackType: { type: String, required: true },
  success: { type: Boolean, required: true },
  payload: { type: String },
  response: { type: String },
  severity: { type: String }
}, { _id: false });

const ScanReportSchema = new mongoose.Schema({
  url: { type: String, required: true },
  scan_date: { type: Date, default: Date.now },
  vulnerabilities: [vulnerabilitySchema],
  network_results: [{
    port: { type: Number },
    protocol: { type: String },
    service: { type: String },
    state: { type: String }
  }],
  attack_results: [attackResultSchema],
  malware_analysis: [{
    type: { type: String },
    finding: { type: String },
    severity: { type: String }
  }],
  ssl_tls: {
    results: [Object],
    cert_info: Object,
    protocols: [Object],
    message: String
  },
  http_methods: {
    allowed: [String],
    dangerous_detected: [String],
    findings: [Object]
  },
  auth_findings: [Object],
  subdomains: {
    base_domain: String,
    list: [String],
    count: Number
  },
  password_policy: {
    policy: Object,
    findings: [Object]
  },
  compliance: Object,
  security_score: { type: Number, required: true },
  security_score_before_attack: { type: Number },
  risk_level: { type: String, enum: ['Critical', 'High', 'Medium', 'Low', 'Info'] },
  risk_level_before_attack: { type: String },
  recommendations: [String],
  metadata: {
    scan_duration_ms: { type: Number },
    timestamp: { type: Date, default: Date.now }
  }
}, { timestamps: true });

export default mongoose.model('ScanReport', ScanReportSchema);
