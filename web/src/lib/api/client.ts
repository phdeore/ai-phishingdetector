import { parseErrorResponse } from "./errors";
import type {
  FeedbackRequest,
  FeedbackResponse,
  HistoryResponse,
  ScanResultResponse,
  SubmitScanRequest,
  SubmitScanResponse,
} from "./types";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";

async function request<T>(
  path: string,
  token: string,
  options: RequestInit = {}
): Promise<T> {
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      ...options.headers,
    },
  });

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }

  return res.json() as Promise<T>;
}

export function submitScan(token: string, body: SubmitScanRequest): Promise<SubmitScanResponse> {
  return request<SubmitScanResponse>("/scan", token, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function getResult(token: string, taskId: string): Promise<ScanResultResponse> {
  return request<ScanResultResponse>(`/result/${taskId}`, token);
}

export function getHistory(token: string, limit = 20, offset = 0): Promise<HistoryResponse> {
  return request<HistoryResponse>(`/history?limit=${limit}&offset=${offset}`, token);
}

export function submitFeedback(token: string, body: FeedbackRequest): Promise<FeedbackResponse> {
  return request<FeedbackResponse>("/feedback", token, {
    method: "POST",
    body: JSON.stringify(body),
  });
}
