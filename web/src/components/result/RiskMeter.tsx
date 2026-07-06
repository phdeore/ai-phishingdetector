const BAR_COLOR_BY_THRESHOLD = (score: number) => {
  if (score >= 0.65) return "bg-red-500";
  if (score >= 0.35) return "bg-amber-500";
  return "bg-green-500";
};

export function RiskMeter({ score }: { score: number }) {
  const percent = Math.round(score * 100);

  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-sm text-gray-600">
        <span>Risk score</span>
        <span className="font-medium text-gray-900">{percent}%</span>
      </div>
      <div className="h-2 w-full overflow-hidden rounded-full bg-gray-200">
        <div
          className={`h-full rounded-full ${BAR_COLOR_BY_THRESHOLD(score)}`}
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}
