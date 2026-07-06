import type { ApiErrorEnvelope } from "./types";

export class ApiError extends Error {
  code: string;
  requestId: string;
  status: number;

  constructor(status: number, envelope: ApiErrorEnvelope) {
    super(envelope.error.message);
    this.name = "ApiError";
    this.status = status;
    this.code = envelope.error.code;
    this.requestId = envelope.error.request_id;
  }
}

export async function parseErrorResponse(res: Response): Promise<ApiError> {
  try {
    const envelope = (await res.json()) as ApiErrorEnvelope;
    return new ApiError(res.status, envelope);
  } catch {
    return new ApiError(res.status, {
      error: { code: "UNKNOWN_ERROR", message: res.statusText || "Request failed", request_id: "" },
    });
  }
}
