import type { ScanResult } from "@/lib/api/types";
import { VerdictBadge } from "./VerdictBadge";
import { RiskMeter } from "./RiskMeter";
import { FeedbackButtons } from "./FeedbackButtons";

export function ResultCard({
  result,
  scanId,
  showFeedback = true,
}: {
  result: ScanResult;
  scanId: string;
  showFeedback?: boolean;
}) {
  return (
    <div className="space-y-4 rounded-lg border border-gray-200 bg-white p-6 shadow-sm">
      <div className="flex items-center justify-between">
        <VerdictBadge verdict={result.verdict} />
        <span className="text-sm text-gray-500">Confidence: {Math.round(result.confidence * 100)}%</span>
      </div>

      <RiskMeter score={result.risk_score} />

      <p className="text-sm text-gray-700">{result.explanation}</p>

      <div className="flex flex-wrap gap-4 text-xs text-gray-500">
        <span>
          VirusTotal queried: <span className="font-medium">{result.metadata.virustotal_queried ? "yes" : "no"}</span>
        </span>
        {result.metadata.engines_total > 0 && (
          <span>
            Engines flagged:{" "}
            <span className="font-medium">
              {result.metadata.engines_malicious}/{result.metadata.engines_total}
            </span>
          </span>
        )}
      </div>

      {showFeedback && <FeedbackButtons scanId={scanId} />}
    </div>
  );
}
