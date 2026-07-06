export type ScanType = "url" | "email";
export type ScanStatus = "pending" | "processing" | "complete" | "failed";
export type Verdict = "safe" | "suspicious" | "phishing" | "unknown";

export interface ScanMetadata {
  virustotal_queried: boolean;
  cache_hit: boolean;
  engines_total: number;
  engines_malicious: number;
}

export interface ScanResult {
  verdict: Verdict;
  risk_score: number;
  confidence: number;
  metadata: ScanMetadata;
  explanation: string;
}

export interface SubmitScanRequest {
  type: ScanType;
  content: string;
}

export interface SubmitScanResponse {
  task_id: string;
  status: "pending";
}

export interface ScanResultResponse {
  task_id: string;
  scan_type: ScanType;
  status: ScanStatus;
  input_content: string;
  result: ScanResult | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface HistoryItem {
  task_id: string;
  scan_type: ScanType;
  status: ScanStatus;
  verdict: Verdict | null;
  risk_score: number | null;
  created_at: string;
}

export interface HistoryResponse {
  items: HistoryItem[];
  total: number;
  limit: number;
  offset: number;
}

export type Vote = "up" | "down";

export interface FeedbackRequest {
  scan_id: string;
  vote: Vote;
}

export interface FeedbackResponse {
  scan_id: string;
  vote: Vote;
  created_at: string;
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    request_id: string;
    [key: string]: unknown;
  };
}
